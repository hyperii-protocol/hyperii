#![forbid(unsafe_code)]
//! # Stage 244: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Quantum-Classical Hybrid Optical Dynamic Slicing & Multiplexing Fabric (`HAHS`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-005: Line-Rate Frame Processing & Ingress Offload Validation
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: Wire Layout, Byte Packing & Alignment Invariants
//! - ADR-360: High-Capacity Free-Space Optical Transmission & Spatial Multiplexing
//! - ADR-397: Trans-Atmospheric Spiral Wavefront Correction & Adaptive Optics
//! - ADR-475: Continuous-Variable Quantum-Classical Hybrid Dynamic Optical Slicing Fabric (Stage 244)
//!
//! Conformance: CONF-226 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 244 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAHS" (0x48, 0x41, 0x48, 0x53).
pub const HAHS_HYBRID_SLICING_MAGIC: [u8; 4] = [0x48, 0x41, 0x48, 0x53];

/// Current Protocol Version for Stage 244.
pub const HAHS_HYBRID_SLICING_VERSION: u8 = 1;

/// Canonical wire length for Stage 244: strictly 240 bytes.
pub const HAHS_HYBRID_SLICING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAHS_HYBRID_SLICING_STR: &str = "HYPERII-V3-HAHS-CV-HYBRID-SLICING-V1";

// ============================================================================
// STAGE 244 PROFILES
// ============================================================================

/// Profile 1: LEO-to-Ground Coexisting CV-QKD & Classical DWDM Slicing.
pub const PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING: u16 = 1;

/// Profile 2: HAPS Relay Spatial-Spectral Hybrid Isolation Mesh.
pub const PROFILE_HAPS_RELAY_SPATIAL_SPECTRAL_HYBRID_ISOLATION_MESH: u16 = 2;

/// Profile 3: GEO Feeder High-Dynamic-Range Quantum-Classical Trunk.
pub const PROFILE_GEO_FEEDER_HIGH_DYNAMIC_RANGE_QUANTUM_CLASSICAL_TRUNK: u16 = 3;

/// Profile 4: Multi-Tenant Dynamic Optical Bandwidth Slicing Fabric.
pub const PROFILE_MULTI_TENANT_DYNAMIC_OPTICAL_BANDWIDTH_SLICING_FABRIC: u16 = 4;

// ============================================================================
// STAGE 244 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAHS_SLICE_ALLOCATION_INITIALIZED: u8 = 0x01;
pub const FLAG_HAHS_CROSSTALK_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAHS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAHS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAHS_STAGES: u8 = FLAG_HAHS_SLICE_ALLOCATION_INITIALIZED
    | FLAG_HAHS_CROSSTALK_TELEMETRY_RESOLVED
    | FLAG_HAHS_STATE_LATCHED
    | FLAG_HAHS_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 244 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAHS_SLICES: u32 = 1;
pub const MAX_HAHS_SLICES: u32 = 256;
pub const MIN_HAHS_RAMAN_SCATTERING_SUPPRESSION_DB_SCALED_100: u32 = 2000; // 20.00 dB
pub const MAX_HAHS_RAMAN_SCATTERING_SUPPRESSION_DB_SCALED_100: u32 = 8000; // 80.00 dB
pub const MIN_HAHS_CLASSICAL_COEXISTENCE_ISOLATION_DB_SCALED_100: u32 = 3000; // 30.00 dB
pub const MAX_HAHS_CLASSICAL_COEXISTENCE_ISOLATION_DB_SCALED_100: u32 = 10000; // 100.00 dB
pub const MIN_HAHS_QUANTUM_CHANNEL_EXCESS_NOISE_PERMILLE: u32 = 1; // 0.001 SNU
pub const MAX_HAHS_QUANTUM_CHANNEL_EXCESS_NOISE_PERMILLE: u32 = 500; // 0.500 SNU
pub const MIN_HAHS_CLASSICAL_DATA_THROUGHPUT_GBPS: u32 = 10;
pub const MAX_HAHS_CLASSICAL_DATA_THROUGHPUT_GBPS: u32 = 10000;
pub const MIN_HAHS_DYNAMIC_SLICING_RECONFIGURATION_US: u32 = 1;
pub const MAX_HAHS_DYNAMIC_SLICING_RECONFIGURATION_US: u32 = 1000;
pub const MIN_HAHS_HYBRID_AVAILABILITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAHS_HYBRID_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAHS_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single hybrid optical slice allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HahsSliceCalibrationEntry {
    pub slice_id: u32,
    pub optical_center_frequency_thz: u32,
    pub guard_band_width_ghz: u32,
    pub allocated_launch_power_dbm_scaled_100: i32,
}

/// Telemetry entry for Raman scattering suppression, isolation, and excess noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HahsCrosstalkTelemetryEntry {
    pub slice_id: u32,
    pub raman_scattering_suppression_db_scaled_100: u32,
    pub classical_coexistence_isolation_db_scaled_100: u32,
    pub quantum_channel_excess_noise_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 244 HAHS Hybrid Slicing Fabric Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HahsDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_slices_count: u32,
    pub mean_raman_scattering_suppression_db_scaled_100: u32,
    pub mean_classical_coexistence_isolation_db_scaled_100: u32,
    pub mean_quantum_channel_excess_noise_permille: u32,
    pub mean_classical_data_throughput_gbps: u32,
    pub mean_dynamic_slicing_reconfiguration_us: u32,
    pub mean_hybrid_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub slice_allocation_merkle_root: [u8; 32],
    pub crosstalk_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HahsDescriptor>() == HAHS_HYBRID_SLICING_WIRE_LEN);

impl HahsDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAHS_HYBRID_SLICING_WIRE_LEN] {
        let mut bytes = [0u8; HAHS_HYBRID_SLICING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_slices_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_raman_scattering_suppression_db_scaled_100
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(
            &self
                .mean_classical_coexistence_isolation_db_scaled_100
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_quantum_channel_excess_noise_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_classical_data_throughput_gbps.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_dynamic_slicing_reconfiguration_us.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_hybrid_availability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.slice_allocation_merkle_root);
        bytes[144..176].copy_from_slice(&self.crosstalk_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_hahs_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAHS_HYBRID_SLICING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HahsCvHybridSlicingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAHS_HYBRID_SLICING_MAGIC {
            return Err(HahsCvHybridSlicingError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HAHS_HYBRID_SLICING_VERSION {
            return Err(HahsCvHybridSlicingError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HAHS_STAGES {
            return Err(HahsCvHybridSlicingError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING
            ..=PROFILE_MULTI_TENANT_DYNAMIC_OPTICAL_BANDWIDTH_SLICING_FABRIC)
            .contains(&profile_id)
        {
            return Err(HahsCvHybridSlicingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_slices_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HAHS_SLICES..=MAX_HAHS_SLICES).contains(&evaluated_slices_count) {
            return Err(HahsCvHybridSlicingError::SlicesOutOfBounds {
                count: evaluated_slices_count,
            });
        }

        let mean_raman_scattering_suppression_db_scaled_100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HAHS_RAMAN_SCATTERING_SUPPRESSION_DB_SCALED_100
            ..=MAX_HAHS_RAMAN_SCATTERING_SUPPRESSION_DB_SCALED_100)
            .contains(&mean_raman_scattering_suppression_db_scaled_100)
        {
            return Err(HahsCvHybridSlicingError::RamanSuppressionOutOfBounds {
                suppression_scaled_100: mean_raman_scattering_suppression_db_scaled_100,
            });
        }

        let mean_classical_coexistence_isolation_db_scaled_100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HAHS_CLASSICAL_COEXISTENCE_ISOLATION_DB_SCALED_100
            ..=MAX_HAHS_CLASSICAL_COEXISTENCE_ISOLATION_DB_SCALED_100)
            .contains(&mean_classical_coexistence_isolation_db_scaled_100)
        {
            return Err(HahsCvHybridSlicingError::CoexistenceIsolationOutOfBounds {
                isolation_scaled_100: mean_classical_coexistence_isolation_db_scaled_100,
            });
        }

        let mean_quantum_channel_excess_noise_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HAHS_QUANTUM_CHANNEL_EXCESS_NOISE_PERMILLE
            ..=MAX_HAHS_QUANTUM_CHANNEL_EXCESS_NOISE_PERMILLE)
            .contains(&mean_quantum_channel_excess_noise_permille)
        {
            return Err(HahsCvHybridSlicingError::ExcessNoiseOutOfBounds {
                excess_noise_permille: mean_quantum_channel_excess_noise_permille,
            });
        }

        let mean_classical_data_throughput_gbps =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HAHS_CLASSICAL_DATA_THROUGHPUT_GBPS..=MAX_HAHS_CLASSICAL_DATA_THROUGHPUT_GBPS)
            .contains(&mean_classical_data_throughput_gbps)
        {
            return Err(HahsCvHybridSlicingError::DataThroughputOutOfBounds {
                throughput_gbps: mean_classical_data_throughput_gbps,
            });
        }

        let mean_dynamic_slicing_reconfiguration_us =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HAHS_DYNAMIC_SLICING_RECONFIGURATION_US
            ..=MAX_HAHS_DYNAMIC_SLICING_RECONFIGURATION_US)
            .contains(&mean_dynamic_slicing_reconfiguration_us)
        {
            return Err(HahsCvHybridSlicingError::ReconfigurationTimeOutOfBounds {
                reconfig_us: mean_dynamic_slicing_reconfiguration_us,
            });
        }

        let mean_hybrid_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HAHS_HYBRID_AVAILABILITY_PERMILLE..=MAX_HAHS_HYBRID_AVAILABILITY_PERMILLE)
            .contains(&mean_hybrid_availability_permille)
        {
            return Err(HahsCvHybridSlicingError::AvailabilityOutOfBounds {
                availability_permille: mean_hybrid_availability_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAHS_LATENCY_NS {
            return Err(HahsCvHybridSlicingError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HahsCvHybridSlicingError::EndpointIdentityCollision);
        }

        let mut slice_allocation_merkle_root = [0u8; 32];
        slice_allocation_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut crosstalk_telemetry_digest = [0u8; 32];
        crosstalk_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_slices_count,
            mean_raman_scattering_suppression_db_scaled_100,
            mean_classical_coexistence_isolation_db_scaled_100,
            mean_quantum_channel_excess_noise_permille,
            mean_classical_data_throughput_gbps,
            mean_dynamic_slicing_reconfiguration_us,
            mean_hybrid_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            slice_allocation_merkle_root,
            crosstalk_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(HahsCvHybridSlicingError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 244 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HahsCvHybridSlicingError {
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
    SlicesOutOfBounds {
        count: u32,
    },
    RamanSuppressionOutOfBounds {
        suppression_scaled_100: u32,
    },
    CoexistenceIsolationOutOfBounds {
        isolation_scaled_100: u32,
    },
    ExcessNoiseOutOfBounds {
        excess_noise_permille: u32,
    },
    DataThroughputOutOfBounds {
        throughput_gbps: u32,
    },
    ReconfigurationTimeOutOfBounds {
        reconfig_us: u32,
    },
    AvailabilityOutOfBounds {
        availability_permille: u32,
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

impl fmt::Display for HahsCvHybridSlicingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid HAHS magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HAHS version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HAHS flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAHS profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Slice calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Crosstalk telemetry entries cannot be empty")
            }
            Self::SlicesOutOfBounds { count } => {
                write!(f, "Slice count out of bounds: {}", count)
            }
            Self::RamanSuppressionOutOfBounds {
                suppression_scaled_100,
            } => {
                write!(
                    f,
                    "Raman scattering suppression out of bounds: {} (scaled x100 dB)",
                    suppression_scaled_100
                )
            }
            Self::CoexistenceIsolationOutOfBounds {
                isolation_scaled_100,
            } => {
                write!(
                    f,
                    "Classical coexistence isolation out of bounds: {} (scaled x100 dB)",
                    isolation_scaled_100
                )
            }
            Self::ExcessNoiseOutOfBounds {
                excess_noise_permille,
            } => {
                write!(
                    f,
                    "Quantum channel excess noise out of bounds: {} permille",
                    excess_noise_permille
                )
            }
            Self::DataThroughputOutOfBounds { throughput_gbps } => {
                write!(
                    f,
                    "Classical data throughput out of bounds: {} Gbps",
                    throughput_gbps
                )
            }
            Self::ReconfigurationTimeOutOfBounds { reconfig_us } => {
                write!(
                    f,
                    "Dynamic slicing reconfiguration time out of bounds: {} us",
                    reconfig_us
                )
            }
            Self::AvailabilityOutOfBounds {
                availability_permille,
            } => {
                write!(
                    f,
                    "Hybrid availability out of bounds: {} permille",
                    availability_permille
                )
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Entry count mismatch: cal={}, telem={}",
                    calibration_count, telemetry_count
                )
            }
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
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: required 0x{:02x}, current 0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for HahsCvHybridSlicingError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_hahs_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAHS_HYBRID_SLICING_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAHS_HYBRID_SLICING_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hahs_merkle_root(entries: &[HahsSliceCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.slice_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.optical_center_frequency_thz.to_le_bytes());
            buf[8..12].copy_from_slice(&e.guard_band_width_ghz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.allocated_launch_power_dbm_scaled_100.to_le_bytes());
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

pub fn make_test_hahs_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xFC;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 244 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 244 HAHS Hybrid Slicing Fabric Engine.
pub struct HahsCvHybridSlicingEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_slices: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    slice_allocation_merkle_root: [u8; 32],
    crosstalk_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_raman_scattering_suppression_db_scaled_100: u32,
    pub mean_classical_coexistence_isolation_db_scaled_100: u32,
    pub mean_quantum_channel_excess_noise_permille: u32,
    pub mean_classical_data_throughput_gbps: u32,
    pub mean_dynamic_slicing_reconfiguration_us: u32,
    pub mean_hybrid_availability_permille: u32,
}

impl HahsCvHybridSlicingEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_slices: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            slice_allocation_merkle_root: [0u8; 32],
            crosstalk_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_raman_scattering_suppression_db_scaled_100: 0,
            mean_classical_coexistence_isolation_db_scaled_100: 0,
            mean_quantum_channel_excess_noise_permille: 0,
            mean_classical_data_throughput_gbps: 0,
            mean_dynamic_slicing_reconfiguration_us: 0,
            mean_hybrid_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize hybrid optical slice allocation, center frequencies, guard bands, and power.
    pub fn initialize_slice_allocation_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HahsSliceCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HahsCvHybridSlicingError> {
        if !(PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING
            ..=PROFILE_MULTI_TENANT_DYNAMIC_OPTICAL_BANDWIDTH_SLICING_FABRIC)
            .contains(&profile_id)
        {
            return Err(HahsCvHybridSlicingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HahsCvHybridSlicingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAHS_SLICES..=MAX_HAHS_SLICES).contains(&count) {
            return Err(HahsCvHybridSlicingError::SlicesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HahsCvHybridSlicingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_slices = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set throughput, reconfiguration speed, and hybrid availability based on profile
        match profile_id {
            PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING => {
                self.mean_classical_data_throughput_gbps = 800; // 800 Gbps
                self.mean_dynamic_slicing_reconfiguration_us = 45; // 45 us
                self.mean_hybrid_availability_permille = 988; // 98.8%
            }
            PROFILE_HAPS_RELAY_SPATIAL_SPECTRAL_HYBRID_ISOLATION_MESH => {
                self.mean_classical_data_throughput_gbps = 1600; // 1.60 Tbps
                self.mean_dynamic_slicing_reconfiguration_us = 25; // 25 us
                self.mean_hybrid_availability_permille = 992; // 99.2%
            }
            PROFILE_GEO_FEEDER_HIGH_DYNAMIC_RANGE_QUANTUM_CLASSICAL_TRUNK => {
                self.mean_classical_data_throughput_gbps = 4000; // 4.00 Tbps
                self.mean_dynamic_slicing_reconfiguration_us = 15; // 15 us
                self.mean_hybrid_availability_permille = 997; // 99.7%
            }
            PROFILE_MULTI_TENANT_DYNAMIC_OPTICAL_BANDWIDTH_SLICING_FABRIC => {
                self.mean_classical_data_throughput_gbps = 8000; // 8.00 Tbps
                self.mean_dynamic_slicing_reconfiguration_us = 5; // 5 us
                self.mean_hybrid_availability_permille = 999; // 99.9%
            }
            _ => {
                self.mean_classical_data_throughput_gbps = 100;
                self.mean_dynamic_slicing_reconfiguration_us = 100;
                self.mean_hybrid_availability_permille = 950;
            }
        }

        let root = compute_hahs_merkle_root(entries);
        self.slice_allocation_merkle_root = root;
        self.lifecycle_flags |= FLAG_HAHS_SLICE_ALLOCATION_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce crosstalk telemetry, Raman scattering suppression, coexistence isolation, and excess noise.
    pub fn resolve_crosstalk_telemetry_and_slicing(
        &mut self,
        telemetry: &[HahsCrosstalkTelemetryEntry],
    ) -> Result<[u8; 32], HahsCvHybridSlicingError> {
        if (self.lifecycle_flags & FLAG_HAHS_SLICE_ALLOCATION_INITIALIZED) == 0 {
            return Err(HahsCvHybridSlicingError::InvalidLifecycleOrder {
                required: FLAG_HAHS_SLICE_ALLOCATION_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HahsCvHybridSlicingError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_slices {
            return Err(HahsCvHybridSlicingError::MismatchedEntryCount {
                calibration_count: self.evaluated_slices as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_raman = 0u64;
        let mut sum_iso = 0u64;
        let mut sum_noise = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.slice_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.raman_scattering_suppression_db_scaled_100.to_le_bytes());
            buf[8..12].copy_from_slice(
                &t.classical_coexistence_isolation_db_scaled_100
                    .to_le_bytes(),
            );
            buf[12..16].copy_from_slice(&t.quantum_channel_excess_noise_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_raman += t.raman_scattering_suppression_db_scaled_100 as u64;
            sum_iso += t.classical_coexistence_isolation_db_scaled_100 as u64;
            sum_noise += t.quantum_channel_excess_noise_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_raman = (sum_raman / n) as u32;
        let avg_iso = (sum_iso / n) as u32;
        let avg_noise = (sum_noise / n) as u32;

        self.mean_raman_scattering_suppression_db_scaled_100 = avg_raman.clamp(
            MIN_HAHS_RAMAN_SCATTERING_SUPPRESSION_DB_SCALED_100,
            MAX_HAHS_RAMAN_SCATTERING_SUPPRESSION_DB_SCALED_100,
        );
        self.mean_classical_coexistence_isolation_db_scaled_100 = avg_iso.clamp(
            MIN_HAHS_CLASSICAL_COEXISTENCE_ISOLATION_DB_SCALED_100,
            MAX_HAHS_CLASSICAL_COEXISTENCE_ISOLATION_DB_SCALED_100,
        );
        self.mean_quantum_channel_excess_noise_permille = avg_noise.clamp(
            MIN_HAHS_QUANTUM_CHANNEL_EXCESS_NOISE_PERMILLE,
            MAX_HAHS_QUANTUM_CHANNEL_EXCESS_NOISE_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.crosstalk_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAHS_CROSSTALK_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HahsDescriptor, [u8; HAHS_HYBRID_SLICING_WIRE_LEN]), HahsCvHybridSlicingError>
    {
        if (self.lifecycle_flags & FLAG_HAHS_CROSSTALK_TELEMETRY_RESOLVED) == 0 {
            return Err(HahsCvHybridSlicingError::InvalidLifecycleOrder {
                required: FLAG_HAHS_CROSSTALK_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HahsCvHybridSlicingError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HAHS_LATENCY_NS {
            return Err(HahsCvHybridSlicingError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAHS_STATE_LATCHED | FLAG_HAHS_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and isolation
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.slice_allocation_merkle_root);
        state_buf[36..68].copy_from_slice(&self.crosstalk_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(
            &self
                .mean_classical_coexistence_isolation_db_scaled_100
                .to_le_bytes(),
        );
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = HahsDescriptor {
            magic: HAHS_HYBRID_SLICING_MAGIC,
            version: HAHS_HYBRID_SLICING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_slices_count: self.evaluated_slices,
            mean_raman_scattering_suppression_db_scaled_100: self
                .mean_raman_scattering_suppression_db_scaled_100,
            mean_classical_coexistence_isolation_db_scaled_100: self
                .mean_classical_coexistence_isolation_db_scaled_100,
            mean_quantum_channel_excess_noise_permille: self
                .mean_quantum_channel_excess_noise_permille,
            mean_classical_data_throughput_gbps: self.mean_classical_data_throughput_gbps,
            mean_dynamic_slicing_reconfiguration_us: self.mean_dynamic_slicing_reconfiguration_us,
            mean_hybrid_availability_permille: self.mean_hybrid_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            slice_allocation_merkle_root: self.slice_allocation_merkle_root,
            crosstalk_telemetry_digest: self.crosstalk_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_hahs_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HahsSliceCalibrationEntry],
        telemetry: &[HahsCrosstalkTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HahsDescriptor, [u8; HAHS_HYBRID_SLICING_WIRE_LEN]), HahsCvHybridSlicingError>
    {
        let t0 = Instant::now();
        self.initialize_slice_allocation_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_crosstalk_telemetry_and_slicing(telemetry)?;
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
    fn test_stage244_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<HahsDescriptor>(),
            HAHS_HYBRID_SLICING_WIRE_LEN,
            "HahsDescriptor wire size must strictly be 240 bytes"
        );
        let desc = HahsDescriptor {
            magic: HAHS_HYBRID_SLICING_MAGIC,
            version: HAHS_HYBRID_SLICING_VERSION,
            flags: FLAG_ALL_HAHS_STAGES,
            profile_id: PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
            epoch: 1,
            evaluated_slices_count: 4,
            mean_raman_scattering_suppression_db_scaled_100: 4500,
            mean_classical_coexistence_isolation_db_scaled_100: 6000,
            mean_quantum_channel_excess_noise_permille: 15,
            mean_classical_data_throughput_gbps: 800,
            mean_dynamic_slicing_reconfiguration_us: 45,
            mean_hybrid_availability_permille: 988,
            execution_latency_ns: 1_000_000,
            tx_master_hgei: [0x11u8; 32],
            rx_target_hgei: [0x22u8; 32],
            slice_allocation_merkle_root: [0x33u8; 32],
            crosstalk_telemetry_digest: [0x44u8; 32],
            latched_post_state_root: [0x55u8; 32],
            keyed_blake3_mac: [0x66u8; 32],
        };
        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), 240);
        assert_eq!(&wire[0..4], &HAHS_HYBRID_SLICING_MAGIC);
    }

    #[test]
    fn test_stage244_merkle_root_single_and_odd() {
        let single = [HahsSliceCalibrationEntry {
            slice_id: 1,
            optical_center_frequency_thz: 193,
            guard_band_width_ghz: 50,
            allocated_launch_power_dbm_scaled_100: 100,
        }];
        let r1 = compute_hahs_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let triple = [
            HahsSliceCalibrationEntry {
                slice_id: 1,
                optical_center_frequency_thz: 193,
                guard_band_width_ghz: 50,
                allocated_launch_power_dbm_scaled_100: 100,
            },
            HahsSliceCalibrationEntry {
                slice_id: 2,
                optical_center_frequency_thz: 194,
                guard_band_width_ghz: 100,
                allocated_launch_power_dbm_scaled_100: 200,
            },
            HahsSliceCalibrationEntry {
                slice_id: 3,
                optical_center_frequency_thz: 195,
                guard_band_width_ghz: 150,
                allocated_launch_power_dbm_scaled_100: 300,
            },
        ];
        let r3 = compute_hahs_merkle_root(&triple);
        assert_ne!(r3, [0u8; 32]);
        assert_ne!(r1, r3);
    }

    #[test]
    fn test_stage244_lifecycle_and_tamper_rejection() {
        let auth_key = [0x55u8; 32];
        let mut engine = HahsCvHybridSlicingEngine::new(0).with_auth_key(auth_key);

        let cal = vec![
            HahsSliceCalibrationEntry {
                slice_id: 1,
                optical_center_frequency_thz: 193,
                guard_band_width_ghz: 50,
                allocated_launch_power_dbm_scaled_100: 100,
            },
            HahsSliceCalibrationEntry {
                slice_id: 2,
                optical_center_frequency_thz: 194,
                guard_band_width_ghz: 100,
                allocated_launch_power_dbm_scaled_100: 200,
            },
        ];

        let telem = vec![
            HahsCrosstalkTelemetryEntry {
                slice_id: 1,
                raman_scattering_suppression_db_scaled_100: 4500,
                classical_coexistence_isolation_db_scaled_100: 5500,
                quantum_channel_excess_noise_permille: 20,
            },
            HahsCrosstalkTelemetryEntry {
                slice_id: 2,
                raman_scattering_suppression_db_scaled_100: 4800,
                classical_coexistence_isolation_db_scaled_100: 5800,
                quantum_channel_excess_noise_permille: 25,
            },
        ];

        let tx = make_test_hahs_node(0x01);
        let rx = make_test_hahs_node(0x02);

        let (desc, wire) = engine
            .execute_full_hahs_lifecycle(
                PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
                &cal,
                &telem,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_slices_count, 2);

        let parsed =
            HahsDescriptor::from_wire_bytes(&wire, &auth_key).expect("Parsing wire bytes failed");
        assert_eq!(parsed, desc);

        // Tamper test
        let mut tampered = wire;
        tampered[20] ^= 0xFF;
        assert!(HahsDescriptor::from_wire_bytes(&tampered, &auth_key).is_err());
    }
}
