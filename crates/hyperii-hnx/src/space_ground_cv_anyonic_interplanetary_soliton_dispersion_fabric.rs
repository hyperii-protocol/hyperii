#![forbid(unsafe_code)]

//! Stage 298: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Non-Linear Soliton Kerr Dispersion Compensation & Phase-Matched Waveguide Fabric (HAMN)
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
//! - ADR-529: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Non-Linear Soliton Kerr Dispersion Compensation & Phase-Matched Waveguide Fabric (Stage 298)
//!
//! Conformance: CONF-280 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 298 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'N' (0x48, 0x41, 0x4D, 0x4E).
pub const HAMN_SOLITON_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x4E];

/// Canonical wire length: strictly 240 bytes.
pub const HAMN_SOLITON_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMN_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const HAMN_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMN-SOLITON-DISPERSION-COMPENSATION-V1";
pub const DOMAIN_HAMN_SOLITON_COMPENSATION_STR: &str = HAMN_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 298 PROFILES
// ============================================================================

/// Profile 1: Non-Linear Kerr Soliton Propagation Routine.
pub const PROFILE_NONLINEAR_SOLITON_PROPAGATION: u16 = 1;

/// Profile 2: Chromatic & Non-Linear Dispersion Compensation Routine.
pub const PROFILE_DISPERSION_COMPENSATION: u16 = 2;

/// Profile 3: Multi-Wavelength Phase-Matched Micro-Comb Routine.
pub const PROFILE_PHASE_MATCHED_FREQUENCY_COMB: u16 = 3;

/// Profile 4: Interplanetary Deep-Space Coherent Transceiver Fabric.
pub const PROFILE_INTERPLANETARY_DEEP_SPACE_TRANSCEIVER: u16 = 4;

// ============================================================================
// STAGE 298 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMN_SOLITON_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMN_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMN_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMN_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMN_STAGES: u8 = FLAG_HAMN_SOLITON_INITIALIZED
    | FLAG_HAMN_TELEMETRY_RESOLVED
    | FLAG_HAMN_STATE_LATCHED
    | FLAG_HAMN_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 298 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMN_NODES: u32 = 1;
pub const MAX_HAMN_NODES: u32 = 1024;
pub const MIN_HAMN_SOLITON_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMN_SOLITON_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMN_DISPERSION_SUPPRESSION_DB: u32 = 10; // 10 dB
pub const MAX_HAMN_DISPERSION_SUPPRESSION_DB: u32 = 60; // 60 dB
pub const MIN_HAMN_KERR_NONLINEARITY_PM2_W: u32 = 10;
pub const MAX_HAMN_KERR_NONLINEARITY_PM2_W: u32 = 10_000;
pub const MIN_HAMN_OPTICAL_CARRIER_WAVELENGTH_NM: u32 = 800;
pub const MAX_HAMN_OPTICAL_CARRIER_WAVELENGTH_NM: u32 = 2200;
pub const MIN_HAMN_DISPERSION_SLOPE_PS_NM2_KM: u32 = 1;
pub const MAX_HAMN_DISPERSION_SLOPE_PS_NM2_KM: u32 = 500;
pub const MIN_HAMN_HETERODYNE_SNR_MARGIN_DB: u32 = 1;
pub const MAX_HAMN_HETERODYNE_SNR_MARGIN_DB: u32 = 50;
pub const MAX_HAMN_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for optical non-linear Kerr and dispersion profiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamnSolitonCalibrationEntry {
    pub node_id: u32,
    pub kerr_nonlinearity_pm2_w: u32,
    pub optical_carrier_wavelength_nm: u32,
    pub dispersion_slope_ps_nm2_km: u32,
}

/// Telemetry entry for soliton fidelity, dispersion suppression, and heterodyne SNR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamnDispersionTelemetryEntry {
    pub node_id: u32,
    pub soliton_fidelity_permille: u32,
    pub dispersion_suppression_db: u32,
    pub heterodyne_snr_margin_db: u32,
}

pub type HamnCalibrationEntry = HamnSolitonCalibrationEntry;
pub type HamnTelemetryEntry = HamnDispersionTelemetryEntry;

pub fn make_test_hamn_node(id: u32) -> HamnSolitonCalibrationEntry {
    HamnSolitonCalibrationEntry {
        node_id: id,
        kerr_nonlinearity_pm2_w: 100,
        optical_carrier_wavelength_nm: 1550,
        dispersion_slope_ps_nm2_km: 20,
    }
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamnDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_soliton_fidelity_permille: u32,
    pub mean_dispersion_suppression_db: u32,
    pub mean_kerr_nonlinearity_pm2_w: u32,
    pub mean_optical_carrier_wavelength_nm: u32,
    pub mean_dispersion_slope_ps_nm2_km: u32,
    pub mean_heterodyne_snr_margin_db: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub soliton_calibration_merkle_root: [u8; 32],
    pub dispersion_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamnDescriptor>() == HAMN_SOLITON_WIRE_LEN);

impl HamnDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMN_SOLITON_WIRE_LEN] {
        let mut out = [0u8; HAMN_SOLITON_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_soliton_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_dispersion_suppression_db.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_kerr_nonlinearity_pm2_w.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_optical_carrier_wavelength_nm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_dispersion_slope_ps_nm2_km.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_heterodyne_snr_margin_db.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.soliton_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.dispersion_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8], auth_key: &[u8; 32]) -> Result<Self, HamnSolitonError> {
        if bytes.len() != HAMN_SOLITON_WIRE_LEN {
            return Err(HamnSolitonError::InvalidWireLength {
                expected: HAMN_SOLITON_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAMN_SOLITON_MAGIC {
            return Err(HamnSolitonError::InvalidMagic {
                expected: HAMN_SOLITON_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HAMN_WIRE_VERSION {
            return Err(HamnSolitonError::InvalidVersion {
                expected: HAMN_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_HAMN_STAGES) != FLAG_ALL_HAMN_STAGES {
            return Err(HamnSolitonError::MissingLifecycleFlags {
                required: FLAG_ALL_HAMN_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamnSolitonError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_soliton_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_dispersion_suppression_db =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_kerr_nonlinearity_pm2_w =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_optical_carrier_wavelength_nm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_dispersion_slope_ps_nm2_km =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_heterodyne_snr_margin_db =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&bytes[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_HAMN_LATENCY_NS {
            return Err(HamnSolitonError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_budget_ns: MAX_HAMN_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamnSolitonError::IdenticalEndpoints);
        }

        let mut soliton_calibration_merkle_root = [0u8; 32];
        soliton_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut dispersion_telemetry_digest = [0u8; 32];
        dispersion_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_hamn_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HamnSolitonError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_soliton_fidelity_permille,
            mean_dispersion_suppression_db,
            mean_kerr_nonlinearity_pm2_w,
            mean_optical_carrier_wavelength_nm,
            mean_dispersion_slope_ps_nm2_km,
            mean_heterodyne_snr_margin_db,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            soliton_calibration_merkle_root,
            dispersion_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 298 ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamnSolitonError {
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidVersion {
        expected: u8,
        actual: u8,
    },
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
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    IdenticalEndpoints,
    SolitonFidelityBelowMinimum {
        actual_permille: u32,
        min_permille: u32,
    },
    DispersionSuppressionOutOfRange {
        actual_db: u32,
        min_db: u32,
        max_db: u32,
    },
    KerrNonlinearityOutOfRange {
        actual_pm2_w: u32,
        min: u32,
        max: u32,
    },
    CarrierWavelengthOutOfRange {
        actual_nm: u32,
        min_nm: u32,
        max_nm: u32,
    },
    DispersionSlopeOutOfRange {
        actual_slope: u32,
        min: u32,
        max: u32,
    },
    HeterodyneSnrMarginOutOfRange {
        actual_db: u32,
        min_db: u32,
        max_db: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_budget_ns: u64,
    },
    MacVerificationFailed,
    LifecyclePhaseOutOfSequence(&'static str),
}

impl fmt::Display for HamnSolitonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HAMN magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid HAMN wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid HAMN version: expected {expected}, got {actual}")
            }
            Self::MissingLifecycleFlags { required, actual } => {
                write!(
                    f,
                    "Missing lifecycle flags: required {required:#x}, got {actual:#x}"
                )
            }
            Self::UnknownProfile(p) => write!(f, "Unknown HAMN profile ID: {p}"),
            Self::EmptyNodeList => write!(f, "Node list cannot be empty"),
            Self::ExcessiveNodeCount { count, max } => {
                write!(f, "Excessive node count: {count} exceeds maximum {max}")
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: current {current}, next {next}")
            }
            Self::IdenticalEndpoints => {
                write!(f, "Identical endpoints: tx_master cannot equal rx_target")
            }
            Self::SolitonFidelityBelowMinimum {
                actual_permille,
                min_permille,
            } => {
                write!(
                    f,
                    "Soliton fidelity {actual_permille} permille below minimum {min_permille}"
                )
            }
            Self::DispersionSuppressionOutOfRange {
                actual_db,
                min_db,
                max_db,
            } => {
                write!(
                    f,
                    "Dispersion suppression {actual_db} dB outside [{min_db}, {max_db}]"
                )
            }
            Self::KerrNonlinearityOutOfRange {
                actual_pm2_w,
                min,
                max,
            } => {
                write!(
                    f,
                    "Kerr nonlinearity {actual_pm2_w} pm^2/W outside [{min}, {max}]"
                )
            }
            Self::CarrierWavelengthOutOfRange {
                actual_nm,
                min_nm,
                max_nm,
            } => {
                write!(
                    f,
                    "Carrier wavelength {actual_nm} nm outside [{min_nm}, {max_nm}]"
                )
            }
            Self::DispersionSlopeOutOfRange {
                actual_slope,
                min,
                max,
            } => {
                write!(
                    f,
                    "Dispersion slope {actual_slope} ps/(nm^2*km) outside [{min}, {max}]"
                )
            }
            Self::HeterodyneSnrMarginOutOfRange {
                actual_db,
                min_db,
                max_db,
            } => {
                write!(
                    f,
                    "Heterodyne SNR margin {actual_db} dB outside [{min_db}, {max_db}]"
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

impl std::error::Error for HamnSolitonError {}

// ============================================================================
// MERKLE TREE & MAC DERIVATION HELPERS
// ============================================================================

pub fn derive_merkle_root_hamn(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HAMN-EMPTY-MERKLE-ROOT");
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

pub fn compute_hamn_mac(data: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(HAMN_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(HAMN_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(key, &payload)
}

// ============================================================================
// STAGE 298 EXECUTION ENGINE
// ============================================================================

#[derive(Debug, Clone)]
pub struct HamnSolitonCompensationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub step1_merkle_root: Option<[u8; 32]>,
    pub step2_telemetry_digest: Option<[u8; 32]>,
    pub evaluated_nodes_count: u32,
    pub mean_soliton_fidelity_permille: u32,
    pub mean_dispersion_suppression_db: u32,
    pub mean_kerr_nonlinearity_pm2_w: u32,
    pub mean_optical_carrier_wavelength_nm: u32,
    pub mean_dispersion_slope_ps_nm2_km: u32,
    pub mean_heterodyne_snr_margin_db: u32,
}

pub type HamnSolitonEngine = HamnSolitonCompensationEngine;

impl HamnSolitonCompensationEngine {
    pub fn new(epoch: u32) -> Self {
        Self {
            current_epoch: epoch,
            auth_key: [0x5Au8; 32],
            step1_merkle_root: None,
            step2_telemetry_digest: None,
            evaluated_nodes_count: 0,
            mean_soliton_fidelity_permille: 0,
            mean_dispersion_suppression_db: 0,
            mean_kerr_nonlinearity_pm2_w: 0,
            mean_optical_carrier_wavelength_nm: 0,
            mean_dispersion_slope_ps_nm2_km: 0,
            mean_heterodyne_snr_margin_db: 0,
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
        calibration: &[HamnSolitonCalibrationEntry],
    ) -> Result<[u8; 32], HamnSolitonError> {
        if !(1..=4).contains(&profile_id) {
            return Err(HamnSolitonError::UnknownProfile(profile_id));
        }
        if calibration.is_empty() {
            return Err(HamnSolitonError::EmptyNodeList);
        }
        if calibration.len() > MAX_HAMN_NODES as usize {
            return Err(HamnSolitonError::ExcessiveNodeCount {
                count: calibration.len() as u32,
                max: MAX_HAMN_NODES,
            });
        }

        let mut sum_kerr: u64 = 0;
        let mut sum_wavelength: u64 = 0;
        let mut sum_slope: u64 = 0;

        let mut leaf_digests = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if entry.kerr_nonlinearity_pm2_w < MIN_HAMN_KERR_NONLINEARITY_PM2_W
                || entry.kerr_nonlinearity_pm2_w > MAX_HAMN_KERR_NONLINEARITY_PM2_W
            {
                return Err(HamnSolitonError::KerrNonlinearityOutOfRange {
                    actual_pm2_w: entry.kerr_nonlinearity_pm2_w,
                    min: MIN_HAMN_KERR_NONLINEARITY_PM2_W,
                    max: MAX_HAMN_KERR_NONLINEARITY_PM2_W,
                });
            }
            if entry.optical_carrier_wavelength_nm < MIN_HAMN_OPTICAL_CARRIER_WAVELENGTH_NM
                || entry.optical_carrier_wavelength_nm > MAX_HAMN_OPTICAL_CARRIER_WAVELENGTH_NM
            {
                return Err(HamnSolitonError::CarrierWavelengthOutOfRange {
                    actual_nm: entry.optical_carrier_wavelength_nm,
                    min_nm: MIN_HAMN_OPTICAL_CARRIER_WAVELENGTH_NM,
                    max_nm: MAX_HAMN_OPTICAL_CARRIER_WAVELENGTH_NM,
                });
            }
            if entry.dispersion_slope_ps_nm2_km < MIN_HAMN_DISPERSION_SLOPE_PS_NM2_KM
                || entry.dispersion_slope_ps_nm2_km > MAX_HAMN_DISPERSION_SLOPE_PS_NM2_KM
            {
                return Err(HamnSolitonError::DispersionSlopeOutOfRange {
                    actual_slope: entry.dispersion_slope_ps_nm2_km,
                    min: MIN_HAMN_DISPERSION_SLOPE_PS_NM2_KM,
                    max: MAX_HAMN_DISPERSION_SLOPE_PS_NM2_KM,
                });
            }

            sum_kerr += entry.kerr_nonlinearity_pm2_w as u64;
            sum_wavelength += entry.optical_carrier_wavelength_nm as u64;
            sum_slope += entry.dispersion_slope_ps_nm2_km as u64;

            let mut node_leaf = [0u8; 16];
            node_leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_leaf[4..8].copy_from_slice(&entry.kerr_nonlinearity_pm2_w.to_le_bytes());
            node_leaf[8..12].copy_from_slice(&entry.optical_carrier_wavelength_nm.to_le_bytes());
            node_leaf[12..16].copy_from_slice(&entry.dispersion_slope_ps_nm2_km.to_le_bytes());
            leaf_digests.push(blake3_hash(&node_leaf));
        }

        let n = calibration.len() as u64;
        self.mean_kerr_nonlinearity_pm2_w = (sum_kerr / n) as u32;
        self.mean_optical_carrier_wavelength_nm = (sum_wavelength / n) as u32;
        self.mean_dispersion_slope_ps_nm2_km = (sum_slope / n) as u32;

        let root = derive_merkle_root_hamn(&leaf_digests);
        self.step1_merkle_root = Some(root);
        Ok(root)
    }

    /// Step 2: Telemetry verification & state digest resolution.
    pub fn execute_step2_resolve_telemetry(
        &mut self,
        telemetry: &[HamnDispersionTelemetryEntry],
    ) -> Result<[u8; 32], HamnSolitonError> {
        if self.step1_merkle_root.is_none() {
            return Err(HamnSolitonError::LifecyclePhaseOutOfSequence(
                "Step 1 calibration must be executed prior to Step 2 telemetry",
            ));
        }
        if telemetry.is_empty() {
            return Err(HamnSolitonError::EmptyNodeList);
        }
        if telemetry.len() > MAX_HAMN_NODES as usize {
            return Err(HamnSolitonError::ExcessiveNodeCount {
                count: telemetry.len() as u32,
                max: MAX_HAMN_NODES,
            });
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_suppression: u64 = 0;
        let mut sum_snr: u64 = 0;

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if entry.soliton_fidelity_permille < MIN_HAMN_SOLITON_FIDELITY_PERMILLE
                || entry.soliton_fidelity_permille > MAX_HAMN_SOLITON_FIDELITY_PERMILLE
            {
                return Err(HamnSolitonError::SolitonFidelityBelowMinimum {
                    actual_permille: entry.soliton_fidelity_permille,
                    min_permille: MIN_HAMN_SOLITON_FIDELITY_PERMILLE,
                });
            }
            if entry.dispersion_suppression_db < MIN_HAMN_DISPERSION_SUPPRESSION_DB
                || entry.dispersion_suppression_db > MAX_HAMN_DISPERSION_SUPPRESSION_DB
            {
                return Err(HamnSolitonError::DispersionSuppressionOutOfRange {
                    actual_db: entry.dispersion_suppression_db,
                    min_db: MIN_HAMN_DISPERSION_SUPPRESSION_DB,
                    max_db: MAX_HAMN_DISPERSION_SUPPRESSION_DB,
                });
            }
            if entry.heterodyne_snr_margin_db < MIN_HAMN_HETERODYNE_SNR_MARGIN_DB
                || entry.heterodyne_snr_margin_db > MAX_HAMN_HETERODYNE_SNR_MARGIN_DB
            {
                return Err(HamnSolitonError::HeterodyneSnrMarginOutOfRange {
                    actual_db: entry.heterodyne_snr_margin_db,
                    min_db: MIN_HAMN_HETERODYNE_SNR_MARGIN_DB,
                    max_db: MAX_HAMN_HETERODYNE_SNR_MARGIN_DB,
                });
            }

            sum_fidelity += entry.soliton_fidelity_permille as u64;
            sum_suppression += entry.dispersion_suppression_db as u64;
            sum_snr += entry.heterodyne_snr_margin_db as u64;

            raw_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.soliton_fidelity_permille.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.dispersion_suppression_db.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.heterodyne_snr_margin_db.to_le_bytes());
        }

        let n = telemetry.len() as u64;
        self.evaluated_nodes_count = telemetry.len() as u32;
        self.mean_soliton_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_dispersion_suppression_db = (sum_suppression / n) as u32;
        self.mean_heterodyne_snr_margin_db = (sum_snr / n) as u32;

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
    ) -> Result<(HamnDescriptor, [u8; HAMN_SOLITON_WIRE_LEN]), HamnSolitonError> {
        let merkle_root =
            self.step1_merkle_root
                .ok_or(HamnSolitonError::LifecyclePhaseOutOfSequence(
                    "Step 1 must be completed prior to Step 3",
                ))?;
        let telemetry_digest =
            self.step2_telemetry_digest
                .ok_or(HamnSolitonError::LifecyclePhaseOutOfSequence(
                    "Step 2 must be completed prior to Step 3",
                ))?;

        if next_epoch <= self.current_epoch {
            return Err(HamnSolitonError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HamnSolitonError::IdenticalEndpoints);
        }
        if elapsed_ns > MAX_HAMN_LATENCY_NS {
            return Err(HamnSolitonError::LatencyBudgetExceeded {
                actual_ns: elapsed_ns,
                max_budget_ns: MAX_HAMN_LATENCY_NS,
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

        let mut desc = HamnDescriptor {
            magic: HAMN_SOLITON_MAGIC,
            version: HAMN_WIRE_VERSION,
            flags: FLAG_ALL_HAMN_STAGES,
            profile_id,
            epoch: next_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_soliton_fidelity_permille: self.mean_soliton_fidelity_permille,
            mean_dispersion_suppression_db: self.mean_dispersion_suppression_db,
            mean_kerr_nonlinearity_pm2_w: self.mean_kerr_nonlinearity_pm2_w,
            mean_optical_carrier_wavelength_nm: self.mean_optical_carrier_wavelength_nm,
            mean_dispersion_slope_ps_nm2_km: self.mean_dispersion_slope_ps_nm2_km,
            mean_heterodyne_snr_margin_db: self.mean_heterodyne_snr_margin_db,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            soliton_calibration_merkle_root: merkle_root,
            dispersion_telemetry_digest: telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_without_mac = desc.to_wire_bytes();
        let mac = compute_hamn_mac(&raw_without_mac[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        self.current_epoch = next_epoch;
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Complete automated 3-step lifecycle wrapper.
    pub fn execute_full_hamn_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamnSolitonCalibrationEntry],
        telemetry: &[HamnDispersionTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HamnDescriptor, [u8; HAMN_SOLITON_WIRE_LEN]), HamnSolitonError> {
        let t0 = Instant::now();
        self.execute_step1_verify_calibration(profile_id, calibration)?;
        self.execute_step2_resolve_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.execute_step3_latch_and_sign(profile_id, tx_master, rx_target, next_epoch, elapsed_ns)
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage298_hamn_descriptor_roundtrip_and_size() {
        assert_eq!(
            core::mem::size_of::<HamnDescriptor>(),
            HAMN_SOLITON_WIRE_LEN
        );

        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = HamnSolitonCompensationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![
            make_test_hamn_node(1),
            make_test_hamn_node(2),
            make_test_hamn_node(3),
            make_test_hamn_node(4),
        ];

        let telemetry = vec![
            HamnDispersionTelemetryEntry {
                node_id: 1,
                soliton_fidelity_permille: 960,
                dispersion_suppression_db: 35,
                heterodyne_snr_margin_db: 25,
            },
            HamnDispersionTelemetryEntry {
                node_id: 2,
                soliton_fidelity_permille: 970,
                dispersion_suppression_db: 40,
                heterodyne_snr_margin_db: 30,
            },
            HamnDispersionTelemetryEntry {
                node_id: 3,
                soliton_fidelity_permille: 955,
                dispersion_suppression_db: 32,
                heterodyne_snr_margin_db: 22,
            },
            HamnDispersionTelemetryEntry {
                node_id: 4,
                soliton_fidelity_permille: 965,
                dispersion_suppression_db: 38,
                heterodyne_snr_margin_db: 28,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hamn_lifecycle(
                PROFILE_NONLINEAR_SOLITON_PROPAGATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 298 HAMN lifecycle execution failed");

        assert_eq!(wire.len(), HAMN_SOLITON_WIRE_LEN);
        assert_eq!(desc.magic, HAMN_SOLITON_MAGIC);
        assert_eq!(desc.version, HAMN_WIRE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAMN_STAGES);
        assert_eq!(desc.profile_id, PROFILE_NONLINEAR_SOLITON_PROPAGATION);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 4);
        assert!(desc.mean_soliton_fidelity_permille >= 900);
        assert!(desc.mean_dispersion_suppression_db >= 10);
        assert!(desc.execution_latency_ns <= MAX_HAMN_LATENCY_NS);

        let decoded = HamnDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding HAMN descriptor from wire failed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage298_hamn_epoch_regression_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];

        let mut engine = HamnSolitonCompensationEngine::new(5).with_auth_key(auth_key);

        let calib = vec![make_test_hamn_node(1)];
        let telem = vec![HamnDispersionTelemetryEntry {
            node_id: 1,
            soliton_fidelity_permille: 950,
            dispersion_suppression_db: 30,
            heterodyne_snr_margin_db: 20,
        }];

        // Epoch regression test
        let res = engine.execute_full_hamn_lifecycle(
            PROFILE_NONLINEAR_SOLITON_PROPAGATION,
            &calib,
            &telem,
            &tx,
            &[0x22u8; 32],
            5, // Same as initial epoch -> must fail
        );
        assert!(matches!(
            res,
            Err(HamnSolitonError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision test
        let res_col = engine.execute_full_hamn_lifecycle(
            PROFILE_NONLINEAR_SOLITON_PROPAGATION,
            &calib,
            &telem,
            &tx,
            &tx, // tx == rx -> must fail
            6,
        );
        assert!(matches!(res_col, Err(HamnSolitonError::IdenticalEndpoints)));
    }

    #[test]
    fn test_stage298_hamn_16_point_adversarial_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = HamnSolitonCompensationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hamn_node(1), make_test_hamn_node(2)];
        let telemetry = vec![
            HamnDispersionTelemetryEntry {
                node_id: 1,
                soliton_fidelity_permille: 960,
                dispersion_suppression_db: 35,
                heterodyne_snr_margin_db: 25,
            },
            HamnDispersionTelemetryEntry {
                node_id: 2,
                soliton_fidelity_permille: 965,
                dispersion_suppression_db: 38,
                heterodyne_snr_margin_db: 28,
            },
        ];

        let (_desc, wire) = engine
            .execute_full_hamn_lifecycle(
                PROFILE_NONLINEAR_SOLITON_PROPAGATION,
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
            let res = HamnDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail verification"
            );
        }
    }
}
