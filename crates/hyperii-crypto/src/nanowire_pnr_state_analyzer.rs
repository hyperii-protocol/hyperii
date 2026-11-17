#![forbid(unsafe_code)]
//! # Stage 233: Cryogenic Multi-Element Superconducting Nanowire Multiplexed Photon-Number-Resolving (PNR) Quantum State Analyzer (`SNPN`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-464: Superconducting Nanowire Multiplexed Photon-Number-Resolving State Analyzer (Stage 233)
//!
//! Conformance: CONF-215 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 233 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNPN" (0x53, 0x4E, 0x50, 0x4E).
pub const SNPN_PNR_ANALYZER_MAGIC: [u8; 4] = [0x53, 0x4E, 0x50, 0x4E];

/// Current Protocol Version for Stage 233.
pub const SNPN_PNR_ANALYZER_VERSION: u8 = 1;

/// Canonical wire length for Stage 233: strictly 240 bytes.
pub const SNPN_PNR_ANALYZER_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNPN_PNR_ANALYZER_STR: &str = "HYPERII-V3-SNPN-PNR-ANALYZER-V1";

// ============================================================================
// STAGE 233 PROFILES
// ============================================================================

/// Profile 1: TiN/NbTiN Multi-Element Parallel Nanowire Array (high kinetic inductance responsivity).
pub const PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY: u16 = 1;

/// Profile 2: Spatially Multiplexed Monolithic PNR Tree (spatially multiplexed binary splitter tree).
pub const PROFILE_SPATIALLY_MULTIPLEXED_MONOLITHIC_PNR_TREE: u16 = 2;

/// Profile 3: Superconducting Microstrip Transmission Delay-Line PNR (kinetic inductance multi-photon encoder).
pub const PROFILE_SUPERCONDUCTING_MICROSTRIP_TRANSMISSION_PNR: u16 = 3;

/// Profile 4: Sub-Kelvin High-Dynamic-Range PNR Analyzer (100 mK dilution refrigerator 100-photon Fock state analyzer).
pub const PROFILE_SUB_KELVIN_HIGH_DYNAMIC_RANGE_PNR_ANALYZER: u16 = 4;

// ============================================================================
// STAGE 233 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNPN_ELEMENT_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_SNPN_PNR_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNPN_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNPN_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNPN_STAGES: u8 = FLAG_SNPN_ELEMENT_ARRAY_INITIALIZED
    | FLAG_SNPN_PNR_TELEMETRY_RESOLVED
    | FLAG_SNPN_STATE_LATCHED
    | FLAG_SNPN_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 233 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNPN_ELEMENTS: u32 = 1;
pub const MAX_SNPN_ELEMENTS: u32 = 1024;
pub const MIN_SNPN_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNPN_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNPN_MAX_RESOLVABLE_PHOTONS: u32 = 2;
pub const MAX_SNPN_MAX_RESOLVABLE_PHOTONS: u32 = 256;
pub const MIN_SNPN_DYNAMIC_RANGE_DB_SCALED_100: u32 = 1000; // 10.00 dB
pub const MAX_SNPN_DYNAMIC_RANGE_DB_SCALED_100: u32 = 8000; // 80.00 dB
pub const MIN_SNPN_TIMING_JITTER_PS: u32 = 1; // 1 ps
pub const MAX_SNPN_TIMING_JITTER_PS: u32 = 250; // 250 ps
pub const MAX_SNPN_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single photon-number-resolving detector element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpnElementCalibrationEntry {
    pub element_id: u32,
    pub bias_current_microamp: u32,
    pub switch_inductance_ph: u32,
    pub reset_time_ps: u32,
}

/// Telemetry entry for Fock-state fidelity, dark counts, and timing jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpnTelemetryEntry {
    pub channel_id: u32,
    pub fock_state_fidelity_permille: u32,
    pub dark_count_cps: u32,
    pub jitter_ps: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 233 SNPN PNR Analyzer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpnDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_elements_count: u32,
    pub mean_pnr_fidelity_permille: u32,
    pub max_resolvable_photon_number: u32,
    pub mean_timing_jitter_ps: u32,
    pub mean_dynamic_range_db_scaled_100: u32,
    pub mean_dark_count_rate_cps: u32,
    pub mean_quantum_efficiency_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub element_array_merkle_root: [u8; 32],
    pub pnr_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnpnDescriptor>() == SNPN_PNR_ANALYZER_WIRE_LEN);

impl SnpnDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNPN_PNR_ANALYZER_WIRE_LEN] {
        let mut bytes = [0u8; SNPN_PNR_ANALYZER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_elements_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_pnr_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.max_resolvable_photon_number.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_timing_jitter_ps.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_dynamic_range_db_scaled_100.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_dark_count_rate_cps.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_quantum_efficiency_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.element_array_merkle_root);
        bytes[144..176].copy_from_slice(&self.pnr_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_snpn_mac(&wire[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let computed = self.compute_mac(auth_key);
        computed == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNPN_PNR_ANALYZER_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnpnStateAnalyzerError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNPN_PNR_ANALYZER_MAGIC {
            return Err(SnpnStateAnalyzerError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNPN_PNR_ANALYZER_VERSION {
            return Err(SnpnStateAnalyzerError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNPN_STAGES {
            return Err(SnpnStateAnalyzerError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY
            ..=PROFILE_SUB_KELVIN_HIGH_DYNAMIC_RANGE_PNR_ANALYZER)
            .contains(&profile_id)
        {
            return Err(SnpnStateAnalyzerError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_elements_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNPN_ELEMENTS..=MAX_SNPN_ELEMENTS).contains(&evaluated_elements_count) {
            return Err(SnpnStateAnalyzerError::ElementsOutOfBounds {
                count: evaluated_elements_count,
            });
        }

        let mean_pnr_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNPN_FIDELITY_PERMILLE..=MAX_SNPN_FIDELITY_PERMILLE)
            .contains(&mean_pnr_fidelity_permille)
        {
            return Err(SnpnStateAnalyzerError::FidelityOutOfBounds {
                fidelity_permille: mean_pnr_fidelity_permille,
            });
        }

        let max_resolvable_photon_number =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNPN_MAX_RESOLVABLE_PHOTONS..=MAX_SNPN_MAX_RESOLVABLE_PHOTONS)
            .contains(&max_resolvable_photon_number)
        {
            return Err(SnpnStateAnalyzerError::ResolvablePhotonsOutOfBounds {
                photons: max_resolvable_photon_number,
            });
        }

        let mean_timing_jitter_ps =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNPN_TIMING_JITTER_PS..=MAX_SNPN_TIMING_JITTER_PS).contains(&mean_timing_jitter_ps)
        {
            return Err(SnpnStateAnalyzerError::TimingJitterOutOfBounds {
                jitter_ps: mean_timing_jitter_ps,
            });
        }

        let mean_dynamic_range_db_scaled_100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SNPN_DYNAMIC_RANGE_DB_SCALED_100..=MAX_SNPN_DYNAMIC_RANGE_DB_SCALED_100)
            .contains(&mean_dynamic_range_db_scaled_100)
        {
            return Err(SnpnStateAnalyzerError::DynamicRangeOutOfBounds {
                dynamic_range_scaled: mean_dynamic_range_db_scaled_100,
            });
        }

        let mean_dark_count_rate_cps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_quantum_efficiency_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNPN_LATENCY_NS {
            return Err(SnpnStateAnalyzerError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnpnStateAnalyzerError::EndpointIdentityCollision);
        }

        let mut element_array_merkle_root = [0u8; 32];
        element_array_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut pnr_telemetry_digest = [0u8; 32];
        pnr_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_elements_count,
            mean_pnr_fidelity_permille,
            max_resolvable_photon_number,
            mean_timing_jitter_ps,
            mean_dynamic_range_db_scaled_100,
            mean_dark_count_rate_cps,
            mean_quantum_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            element_array_merkle_root,
            pnr_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(SnpnStateAnalyzerError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 233 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnpnStateAnalyzerError {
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
    ElementsOutOfBounds {
        count: u32,
    },
    FidelityOutOfBounds {
        fidelity_permille: u32,
    },
    ResolvablePhotonsOutOfBounds {
        photons: u32,
    },
    TimingJitterOutOfBounds {
        jitter_ps: u32,
    },
    DynamicRangeOutOfBounds {
        dynamic_range_scaled: u32,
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

impl fmt::Display for SnpnStateAnalyzerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => write!(f, "Invalid SNPN magic bytes: {:?}", found),
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNPN version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNPN flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNPN profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Element calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => write!(f, "PNR telemetry entries cannot be empty"),
            Self::ElementsOutOfBounds { count } => write!(f, "Elements out of bounds: {}", count),
            Self::FidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "PNR fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::ResolvablePhotonsOutOfBounds { photons } => {
                write!(f, "Resolvable photons out of bounds: {}", photons)
            }
            Self::TimingJitterOutOfBounds { jitter_ps } => {
                write!(f, "Timing jitter out of bounds: {} ps", jitter_ps)
            }
            Self::DynamicRangeOutOfBounds {
                dynamic_range_scaled,
            } => {
                write!(
                    f,
                    "Dynamic range out of bounds: {} (scaled)",
                    dynamic_range_scaled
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

impl std::error::Error for SnpnStateAnalyzerError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_snpn_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNPN_PNR_ANALYZER_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNPN_PNR_ANALYZER_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snpn_merkle_root(entries: &[SnpnElementCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.element_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.bias_current_microamp.to_le_bytes());
            buf[8..12].copy_from_slice(&e.switch_inductance_ph.to_le_bytes());
            buf[12..16].copy_from_slice(&e.reset_time_ps.to_le_bytes());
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

pub fn make_test_snpn_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xBE;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 233 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 233 SNPN PNR Analyzer.
pub struct SnpnStateAnalyzerEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_elements: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    element_array_merkle_root: [u8; 32],
    pnr_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_pnr_fidelity_permille: u32,
    pub max_resolvable_photon_number: u32,
    pub mean_timing_jitter_ps: u32,
    pub mean_dynamic_range_db_scaled_100: u32,
    pub mean_dark_count_rate_cps: u32,
    pub mean_quantum_efficiency_permille: u32,
}

impl SnpnStateAnalyzerEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_elements: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            element_array_merkle_root: [0u8; 32],
            pnr_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_pnr_fidelity_permille: 0,
            max_resolvable_photon_number: 0,
            mean_timing_jitter_ps: 0,
            mean_dynamic_range_db_scaled_100: 0,
            mean_dark_count_rate_cps: 0,
            mean_quantum_efficiency_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize element array calibration, bias currents, and maximum resolvable photons.
    pub fn initialize_element_array_and_pnr_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnpnElementCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnpnStateAnalyzerError> {
        if !(PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY
            ..=PROFILE_SUB_KELVIN_HIGH_DYNAMIC_RANGE_PNR_ANALYZER)
            .contains(&profile_id)
        {
            return Err(SnpnStateAnalyzerError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnpnStateAnalyzerError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNPN_ELEMENTS..=MAX_SNPN_ELEMENTS).contains(&count) {
            return Err(SnpnStateAnalyzerError::ElementsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnpnStateAnalyzerError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_elements = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set max resolvable photon number and dynamic range based on profile and element count
        match profile_id {
            PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY => {
                self.max_resolvable_photon_number =
                    count.clamp(MIN_SNPN_MAX_RESOLVABLE_PHOTONS, 64);
                self.mean_dynamic_range_db_scaled_100 = 4500; // 45.00 dB
                self.mean_quantum_efficiency_permille = 980; // 98.0%
            }
            PROFILE_SPATIALLY_MULTIPLEXED_MONOLITHIC_PNR_TREE => {
                self.max_resolvable_photon_number = (count * 2).clamp(
                    MIN_SNPN_MAX_RESOLVABLE_PHOTONS,
                    MAX_SNPN_MAX_RESOLVABLE_PHOTONS,
                );
                self.mean_dynamic_range_db_scaled_100 = 5000; // 50.00 dB
                self.mean_quantum_efficiency_permille = 965; // 96.5%
            }
            PROFILE_SUPERCONDUCTING_MICROSTRIP_TRANSMISSION_PNR => {
                self.max_resolvable_photon_number = (count * 4).clamp(
                    MIN_SNPN_MAX_RESOLVABLE_PHOTONS,
                    MAX_SNPN_MAX_RESOLVABLE_PHOTONS,
                );
                self.mean_dynamic_range_db_scaled_100 = 5500; // 55.00 dB
                self.mean_quantum_efficiency_permille = 950; // 95.0%
            }
            PROFILE_SUB_KELVIN_HIGH_DYNAMIC_RANGE_PNR_ANALYZER => {
                self.max_resolvable_photon_number = 100.min(MAX_SNPN_MAX_RESOLVABLE_PHOTONS);
                self.mean_dynamic_range_db_scaled_100 = 7000; // 70.00 dB
                self.mean_quantum_efficiency_permille = 990; // 99.0%
            }
            _ => {
                self.max_resolvable_photon_number = count.clamp(
                    MIN_SNPN_MAX_RESOLVABLE_PHOTONS,
                    MAX_SNPN_MAX_RESOLVABLE_PHOTONS,
                );
                self.mean_dynamic_range_db_scaled_100 = 4000;
                self.mean_quantum_efficiency_permille = 950;
            }
        }

        let root = compute_snpn_merkle_root(entries);
        self.element_array_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNPN_ELEMENT_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce Fock-state fidelity, dark count rate, and single-photon timing jitter.
    pub fn transduce_pnr_state_telemetry(
        &mut self,
        telemetry: &[SnpnTelemetryEntry],
    ) -> Result<[u8; 32], SnpnStateAnalyzerError> {
        if (self.lifecycle_flags & FLAG_SNPN_ELEMENT_ARRAY_INITIALIZED) == 0 {
            return Err(SnpnStateAnalyzerError::InvalidLifecycleOrder {
                required: FLAG_SNPN_ELEMENT_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnpnStateAnalyzerError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_elements {
            return Err(SnpnStateAnalyzerError::MismatchedEntryCount {
                calibration_count: self.evaluated_elements as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fidelity = 0u64;
        let mut sum_dark = 0u64;
        let mut sum_jitter = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.fock_state_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.dark_count_cps.to_le_bytes());
            buf[12..16].copy_from_slice(&t.jitter_ps.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fidelity += t.fock_state_fidelity_permille as u64;
            sum_dark += t.dark_count_cps as u64;
            sum_jitter += t.jitter_ps as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fidelity = (sum_fidelity / n) as u32;
        let avg_dark = (sum_dark / n) as u32;
        let avg_jitter = (sum_jitter / n) as u32;

        self.mean_pnr_fidelity_permille =
            avg_fidelity.clamp(MIN_SNPN_FIDELITY_PERMILLE, MAX_SNPN_FIDELITY_PERMILLE);
        self.mean_dark_count_rate_cps = avg_dark;
        self.mean_timing_jitter_ps =
            avg_jitter.clamp(MIN_SNPN_TIMING_JITTER_PS, MAX_SNPN_TIMING_JITTER_PS);

        let digest = blake3_hash(&telem_bytes);
        self.pnr_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNPN_PNR_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnpnDescriptor, [u8; SNPN_PNR_ANALYZER_WIRE_LEN]), SnpnStateAnalyzerError> {
        if (self.lifecycle_flags & FLAG_SNPN_PNR_TELEMETRY_RESOLVED) == 0 {
            return Err(SnpnStateAnalyzerError::InvalidLifecycleOrder {
                required: FLAG_SNPN_PNR_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnpnStateAnalyzerError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNPN_LATENCY_NS {
            return Err(SnpnStateAnalyzerError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNPN_STATE_LATCHED | FLAG_SNPN_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, and endpoints
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.element_array_merkle_root);
        state_buf[36..68].copy_from_slice(&self.pnr_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_pnr_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = SnpnDescriptor {
            magic: SNPN_PNR_ANALYZER_MAGIC,
            version: SNPN_PNR_ANALYZER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_elements_count: self.evaluated_elements,
            mean_pnr_fidelity_permille: self.mean_pnr_fidelity_permille,
            max_resolvable_photon_number: self.max_resolvable_photon_number,
            mean_timing_jitter_ps: self.mean_timing_jitter_ps,
            mean_dynamic_range_db_scaled_100: self.mean_dynamic_range_db_scaled_100,
            mean_dark_count_rate_cps: self.mean_dark_count_rate_cps,
            mean_quantum_efficiency_permille: self.mean_quantum_efficiency_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            element_array_merkle_root: self.element_array_merkle_root,
            pnr_telemetry_digest: self.pnr_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_snpn_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnpnElementCalibrationEntry],
        telemetry: &[SnpnTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SnpnDescriptor, [u8; SNPN_PNR_ANALYZER_WIRE_LEN]), SnpnStateAnalyzerError> {
        let t0 = Instant::now();
        self.initialize_element_array_and_pnr_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.transduce_pnr_state_telemetry(telemetry)?;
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
    fn test_stage233_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<SnpnDescriptor>(),
            SNPN_PNR_ANALYZER_WIRE_LEN,
            "SnpnDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage233_merkle_root_single_and_odd() {
        let single = vec![SnpnElementCalibrationEntry {
            element_id: 1,
            bias_current_microamp: 25,
            switch_inductance_ph: 150,
            reset_time_ps: 300,
        }];
        let r1 = compute_snpn_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            single[0],
            SnpnElementCalibrationEntry {
                element_id: 2,
                bias_current_microamp: 27,
                switch_inductance_ph: 155,
                reset_time_ps: 310,
            },
            SnpnElementCalibrationEntry {
                element_id: 3,
                bias_current_microamp: 30,
                switch_inductance_ph: 160,
                reset_time_ps: 320,
            },
        ];
        let r_odd = compute_snpn_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage233_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_snpn_node(0x11);
        let target = make_test_snpn_node(0x22);

        let calibration = vec![
            SnpnElementCalibrationEntry {
                element_id: 1,
                bias_current_microamp: 25,
                switch_inductance_ph: 150,
                reset_time_ps: 300,
            },
            SnpnElementCalibrationEntry {
                element_id: 2,
                bias_current_microamp: 27,
                switch_inductance_ph: 155,
                reset_time_ps: 310,
            },
        ];

        let telemetry = vec![
            SnpnTelemetryEntry {
                channel_id: 1,
                fock_state_fidelity_permille: 980,
                dark_count_cps: 4,
                jitter_ps: 14,
            },
            SnpnTelemetryEntry {
                channel_id: 2,
                fock_state_fidelity_permille: 986,
                dark_count_cps: 6,
                jitter_ps: 16,
            },
        ];

        let mut engine = SnpnStateAnalyzerEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snpn_lifecycle(
                PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY,
                &calibration,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Stage 233 SNPN lifecycle failed");

        assert_eq!(desc.magic, SNPN_PNR_ANALYZER_MAGIC);
        assert_eq!(desc.version, SNPN_PNR_ANALYZER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNPN_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_elements_count, 2);
        assert_eq!(desc.mean_pnr_fidelity_permille, 983);
        assert_eq!(desc.mean_timing_jitter_ps, 15);
        assert_eq!(desc.mean_dark_count_rate_cps, 5);
        assert_eq!(wire.len(), SNPN_PNR_ANALYZER_WIRE_LEN);

        let decoded =
            SnpnDescriptor::from_wire_bytes(&wire, &auth_key).expect("Deserialization failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}
