#![forbid(unsafe_code)]
//! # Stage 193: Cavity Polariton Condensate Room-Temperature Quantum Optical Bistability & Non-Equilibrium Soliton Router Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-393: Cavity Polariton Condensate Room-Temperature Optical Bistability Interfaces
//! - ADR-424: Cavity Polariton Condensate Room-Temperature Quantum Optical Bistability & Non-Equilibrium Soliton Router Engine (Stage 193)
//! - IETF draft-hyperii-core-protocol-03: Section 9.193 (Stage 193 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 193 HCPR Polariton Condensate Wire Descriptor (`HCPR` in ASCII).
pub const HCPR_POLARITON_CONDENSATE_MAGIC: [u8; 4] = [0x48, 0x43, 0x50, 0x52];

/// Wire protocol version for Stage 193 HCPR Polariton Condensate Engine.
pub const HCPR_POLARITON_CONDENSATE_VERSION: u8 = 1;

/// Exact wire length for Stage 193 Canonical Wire Descriptor (240 bytes).
pub const HCPR_POLARITON_CONDENSATE_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 193 BLAKE3 MAC verification.
pub const DOMAIN_HCPR_POLARITON_CONDENSATE_STR: &str = "HYPERII-V3-CAVITY-POLARITON-CONDENSATE-V1";

/// Stage lifecycle flags.
pub const FLAG_HCPR_CAVITY_PUMPING_CALIBRATED: u8 = 0x01;
pub const FLAG_HCPR_SOLITON_ROUTING_MEASURED: u8 = 0x02;
pub const FLAG_HCPR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HCPR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HCPR_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Perovskite microcavity room-temperature polariton condensate profile.
pub const PROFILE_PEROVSKITE_MICROCAVITY_ROOM_TEMP_POLARITON: u16 = 1;

/// Zinc oxide (ZnO) wide-bandgap exciton polariton condensate profile.
pub const PROFILE_ZNO_WIDE_BANDGAP_EXCITON_POLARITON_CONDENSATE: u16 = 2;

/// Transition metal dichalcogenide (TMD) monolayer chiral soliton router profile.
pub const PROFILE_TMD_MONOLAYER_COUPLED_CHIRAL_SOLITON_ROUTER: u16 = 3;

/// Organic microcavity ultrafast optical bistability profile.
pub const PROFILE_ORGANIC_MICROCAVITY_ULTRAFAST_OPTICAL_BISTABILITY: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated polariton microcavity channels (1 channel).
pub const MIN_HCPR_CHANNEL_COUNT: u32 = 1;
/// Maximum allowable evaluated polariton microcavity channels (1,000 channels).
pub const MAX_HCPR_CHANNEL_COUNT: u32 = 1_000;

/// Minimum Rabi splitting energy in meV (10 meV).
pub const MIN_HCPR_RABI_SPLITTING_MEV: u32 = 10;
/// Maximum Rabi splitting energy in meV (500 meV).
pub const MAX_HCPR_RABI_SPLITTING_MEV: u32 = 500;

/// Minimum condensation threshold power in μW (10 μW).
pub const MIN_HCPR_CONDENSATION_THRESHOLD_UW: u32 = 10;
/// Maximum condensation threshold power in μW (50,000 μW = 50 mW).
pub const MAX_HCPR_CONDENSATION_THRESHOLD_UW: u32 = 50_000;

/// Minimum bistability hysteresis width in permille (10 ‰ = 1.0%).
pub const MIN_HCPR_BISTABILITY_WIDTH_PERMILLE: u32 = 10;
/// Maximum bistability hysteresis width in permille (950 ‰ = 95.0%).
pub const MAX_HCPR_BISTABILITY_WIDTH_PERMILLE: u32 = 950;

/// Minimum soliton propagation velocity in km/s (100 km/s).
pub const MIN_HCPR_SOLITON_VELOCITY_KM_S: u32 = 100;
/// Maximum soliton propagation velocity in km/s (50,000 km/s).
pub const MAX_HCPR_SOLITON_VELOCITY_KM_S: u32 = 50_000;

/// Minimum optical switching energy in attojoules (1 aJ).
pub const MIN_HCPR_SWITCHING_ENERGY_AJ: u32 = 1;
/// Maximum optical switching energy in attojoules (10,000 aJ = 10 fJ).
pub const MAX_HCPR_SWITCHING_ENERGY_AJ: u32 = 10_000;

/// Minimum soliton routing extinction ratio in permille (500 ‰ = 50.0%).
pub const MIN_HCPR_EXTINCTION_RATIO_PERMILLE: u32 = 500;
/// Maximum soliton routing extinction ratio in permille (999 ‰ = 99.9%).
pub const MAX_HCPR_EXTINCTION_RATIO_PERMILLE: u32 = 999;

/// Maximum allowable execution latency for Stage 193 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HCPR_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 193 HCPR Polariton Condensate Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HcprPolaritonCondensateError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion {
        version: u8,
    },
    IncompleteLifecycleFlags {
        flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    NonMonotonicEpoch {
        last_epoch: u32,
        proposed: u32,
    },
    ChannelCountOutOfBounds {
        count: u32,
    },
    RabiSplittingOutOfBounds {
        rabi_mev: u32,
    },
    CondensationThresholdOutOfBounds {
        threshold_uw: u32,
    },
    BistabilityWidthOutOfBounds {
        width_permille: u32,
    },
    SolitonVelocityOutOfBounds {
        velocity_km_s: u32,
    },
    SwitchingEnergyOutOfBounds {
        energy_aj: u32,
    },
    ExtinctionRatioOutOfBounds {
        extinction_permille: u32,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        tele_count: usize,
    },
    EndpointIdentityCollision,
    LatencyBudgetExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        expected_flag: u8,
        current_flags: u8,
    },
}

impl fmt::Display for HcprPolaritonCondensateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HCPR wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HCPR magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HCPR wire version: {version} (expected {HCPR_POLARITON_CONDENSATE_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HCPR lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HCPR_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HCPR profile ID: {profile_id} (allowed: 1..=4)")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: last={last_epoch}, proposed={proposed}"
                )
            }
            Self::ChannelCountOutOfBounds { count } => {
                write!(
                    f,
                    "HCPR evaluated channel count {count} out of bounds ({MIN_HCPR_CHANNEL_COUNT}..={MAX_HCPR_CHANNEL_COUNT})"
                )
            }
            Self::RabiSplittingOutOfBounds { rabi_mev } => {
                write!(
                    f,
                    "Vacuum Rabi splitting {rabi_mev} meV out of bounds ({MIN_HCPR_RABI_SPLITTING_MEV}..={MAX_HCPR_RABI_SPLITTING_MEV})"
                )
            }
            Self::CondensationThresholdOutOfBounds { threshold_uw } => {
                write!(
                    f,
                    "Condensation threshold {threshold_uw} μW out of bounds ({MIN_HCPR_CONDENSATION_THRESHOLD_UW}..={MAX_HCPR_CONDENSATION_THRESHOLD_UW})"
                )
            }
            Self::BistabilityWidthOutOfBounds { width_permille } => {
                write!(
                    f,
                    "Bistability hysteresis width {width_permille} ‰ out of bounds ({MIN_HCPR_BISTABILITY_WIDTH_PERMILLE}..={MAX_HCPR_BISTABILITY_WIDTH_PERMILLE})"
                )
            }
            Self::SolitonVelocityOutOfBounds { velocity_km_s } => {
                write!(
                    f,
                    "Soliton propagation velocity {velocity_km_s} km/s out of bounds ({MIN_HCPR_SOLITON_VELOCITY_KM_S}..={MAX_HCPR_SOLITON_VELOCITY_KM_S})"
                )
            }
            Self::SwitchingEnergyOutOfBounds { energy_aj } => {
                write!(
                    f,
                    "Optical switching energy {energy_aj} aJ out of bounds ({MIN_HCPR_SWITCHING_ENERGY_AJ}..={MAX_HCPR_SWITCHING_ENERGY_AJ})"
                )
            }
            Self::ExtinctionRatioOutOfBounds {
                extinction_permille,
            } => {
                write!(
                    f,
                    "Routing extinction ratio {extinction_permille} ‰ out of bounds ({MIN_HCPR_EXTINCTION_RATIO_PERMILLE}..={MAX_HCPR_EXTINCTION_RATIO_PERMILLE})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "HCPR cavity pumping calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "HCPR soliton routing telemetry entries set cannot be empty"
                )
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibrations={cal_count}, telemetry={tele_count}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Cryptographic endpoint collision: tx_master and rx_target must be distinct"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "HCPR execution latency {latency_ns} ns exceeded budget of {MAX_HCPR_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HCPR descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HCPR lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HcprPolaritonCondensateError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual polariton microcavity channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HcprCavityPumpingCalibrationEntry {
    pub channel_index: u32,
    pub rabi_splitting_energy_mev: u32,
    pub condensation_threshold_u_w: u32,
    pub bistability_hysteresis_width_permille: u32,
}

/// Telemetry measurement for soliton routing and optical bistability switching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HcprSolitonRoutingTelemetryEntry {
    pub channel_index: u32,
    pub soliton_propagation_velocity_km_s: u32,
    pub switching_energy_attojoules: u32,
    pub extinction_ratio_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 193 HCPR Polariton Condensate Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HcprPolaritonCondensateDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_channel_count: u32,
    pub mean_rabi_splitting_energy_mev: u32,
    pub mean_condensation_threshold_u_w: u32,
    pub mean_bistability_hysteresis_width_permille: u32,
    pub mean_soliton_propagation_velocity_km_s: u32,
    pub mean_switching_energy_attojoules: u32,
    pub mean_extinction_ratio_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cavity_calibration_merkle_root: [u8; 32],
    pub soliton_routing_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HcprPolaritonCondensateDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HCPR_POLARITON_CONDENSATE_WIRE_LEN] {
        let mut bytes = [0u8; HCPR_POLARITON_CONDENSATE_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_channel_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_rabi_splitting_energy_mev.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_condensation_threshold_u_w.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_bistability_hysteresis_width_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_soliton_propagation_velocity_km_s.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_switching_energy_attojoules.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_extinction_ratio_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.cavity_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.soliton_routing_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HCPR_POLARITON_CONDENSATE_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HcprPolaritonCondensateError> {
        if bytes.len() != HCPR_POLARITON_CONDENSATE_WIRE_LEN {
            return Err(HcprPolaritonCondensateError::InvalidWireLength {
                expected: HCPR_POLARITON_CONDENSATE_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HCPR_POLARITON_CONDENSATE_MAGIC {
            return Err(HcprPolaritonCondensateError::InvalidMagic {
                expected: HCPR_POLARITON_CONDENSATE_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HCPR_POLARITON_CONDENSATE_VERSION {
            return Err(HcprPolaritonCondensateError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HCPR_STAGES != FLAG_ALL_HCPR_STAGES {
            return Err(HcprPolaritonCondensateError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HcprPolaritonCondensateError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_channel_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HCPR_CHANNEL_COUNT..=MAX_HCPR_CHANNEL_COUNT).contains(&evaluated_channel_count) {
            return Err(HcprPolaritonCondensateError::ChannelCountOutOfBounds {
                count: evaluated_channel_count,
            });
        }

        let mean_rabi_splitting_energy_mev =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HCPR_RABI_SPLITTING_MEV..=MAX_HCPR_RABI_SPLITTING_MEV)
            .contains(&mean_rabi_splitting_energy_mev)
        {
            return Err(HcprPolaritonCondensateError::RabiSplittingOutOfBounds {
                rabi_mev: mean_rabi_splitting_energy_mev,
            });
        }

        let mean_condensation_threshold_u_w =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HCPR_CONDENSATION_THRESHOLD_UW..=MAX_HCPR_CONDENSATION_THRESHOLD_UW)
            .contains(&mean_condensation_threshold_u_w)
        {
            return Err(
                HcprPolaritonCondensateError::CondensationThresholdOutOfBounds {
                    threshold_uw: mean_condensation_threshold_u_w,
                },
            );
        }

        let mean_bistability_hysteresis_width_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HCPR_BISTABILITY_WIDTH_PERMILLE..=MAX_HCPR_BISTABILITY_WIDTH_PERMILLE)
            .contains(&mean_bistability_hysteresis_width_permille)
        {
            return Err(HcprPolaritonCondensateError::BistabilityWidthOutOfBounds {
                width_permille: mean_bistability_hysteresis_width_permille,
            });
        }

        let mean_soliton_propagation_velocity_km_s =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HCPR_SOLITON_VELOCITY_KM_S..=MAX_HCPR_SOLITON_VELOCITY_KM_S)
            .contains(&mean_soliton_propagation_velocity_km_s)
        {
            return Err(HcprPolaritonCondensateError::SolitonVelocityOutOfBounds {
                velocity_km_s: mean_soliton_propagation_velocity_km_s,
            });
        }

        let mean_switching_energy_attojoules =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HCPR_SWITCHING_ENERGY_AJ..=MAX_HCPR_SWITCHING_ENERGY_AJ)
            .contains(&mean_switching_energy_attojoules)
        {
            return Err(HcprPolaritonCondensateError::SwitchingEnergyOutOfBounds {
                energy_aj: mean_switching_energy_attojoules,
            });
        }

        let mean_extinction_ratio_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HCPR_EXTINCTION_RATIO_PERMILLE..=MAX_HCPR_EXTINCTION_RATIO_PERMILLE)
            .contains(&mean_extinction_ratio_permille)
        {
            return Err(HcprPolaritonCondensateError::ExtinctionRatioOutOfBounds {
                extinction_permille: mean_extinction_ratio_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HCPR_LATENCY_NS {
            return Err(HcprPolaritonCondensateError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HcprPolaritonCondensateError::EndpointIdentityCollision);
        }

        let mut cavity_calibration_merkle_root = [0u8; 32];
        cavity_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut soliton_routing_digest = [0u8; 32];
        soliton_routing_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_channel_count,
            mean_rabi_splitting_energy_mev,
            mean_condensation_threshold_u_w,
            mean_bistability_hysteresis_width_permille,
            mean_soliton_propagation_velocity_km_s,
            mean_switching_energy_attojoules,
            mean_extinction_ratio_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cavity_calibration_merkle_root,
            soliton_routing_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HcprPolaritonCondensateError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hcpr_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HCPR-EMPTY-LEAF");
    }
    if leaves.len() == 1 {
        let mut buf = [0u8; 64];
        buf[0..32].copy_from_slice(&leaves[0]);
        buf[32..64].copy_from_slice(&leaves[0]);
        return blake3_hash(&buf);
    }

    let mut current_level = leaves.to_vec();
    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));
        for chunk in current_level.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() > 1 { chunk[1] } else { left };
            let mut pair = [0u8; 64];
            pair[0..32].copy_from_slice(&left);
            pair[32..64].copy_from_slice(&right);
            next_level.push(blake3_hash(&pair));
        }
        current_level = next_level;
    }
    current_level[0]
}

/// Computes keyed BLAKE3 MAC over bytes 0..208 under provided authentication key.
pub fn compute_hcpr_polariton_condensate_mac(
    bytes_0_to_208: &[u8],
    auth_key: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HCPR_POLARITON_CONDENSATE_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 193 Cavity Polariton Condensate Room-Temperature Quantum Optical Bistability & Non-Equilibrium Soliton Router Engine.
#[derive(Debug)]
pub struct HcprPolaritonCondensateEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HcprCavityPumpingCalibrationEntry>,
    telemetry: Vec<HcprSolitonRoutingTelemetryEntry>,
    cavity_merkle_root: [u8; 32],
    soliton_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HcprPolaritonCondensateEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_PEROVSKITE_MICROCAVITY_ROOM_TEMP_POLARITON,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            cavity_merkle_root: [0u8; 32],
            soliton_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests polariton microcavity pumping calibrations and constructs Merkle root.
    pub fn step1_calibrate_cavity_pumping(
        &mut self,
        profile_id: u16,
        calibrations: &[HcprCavityPumpingCalibrationEntry],
    ) -> Result<[u8; 32], HcprPolaritonCondensateError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HcprPolaritonCondensateError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HcprPolaritonCondensateError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HCPR_CHANNEL_COUNT as usize {
            return Err(HcprPolaritonCondensateError::ChannelCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HCPR_RABI_SPLITTING_MEV..=MAX_HCPR_RABI_SPLITTING_MEV)
                .contains(&cal.rabi_splitting_energy_mev)
            {
                return Err(HcprPolaritonCondensateError::RabiSplittingOutOfBounds {
                    rabi_mev: cal.rabi_splitting_energy_mev,
                });
            }
            if !(MIN_HCPR_CONDENSATION_THRESHOLD_UW..=MAX_HCPR_CONDENSATION_THRESHOLD_UW)
                .contains(&cal.condensation_threshold_u_w)
            {
                return Err(
                    HcprPolaritonCondensateError::CondensationThresholdOutOfBounds {
                        threshold_uw: cal.condensation_threshold_u_w,
                    },
                );
            }
            if !(MIN_HCPR_BISTABILITY_WIDTH_PERMILLE..=MAX_HCPR_BISTABILITY_WIDTH_PERMILLE)
                .contains(&cal.bistability_hysteresis_width_permille)
            {
                return Err(HcprPolaritonCondensateError::BistabilityWidthOutOfBounds {
                    width_permille: cal.bistability_hysteresis_width_permille,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.channel_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.rabi_splitting_energy_mev.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.condensation_threshold_u_w.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.bistability_hysteresis_width_permille.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hcpr_merkle_root(&leaf_hashes);
        self.cavity_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HCPR_CAVITY_PUMPING_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests soliton routing and bistability switching measurements and constructs telemetry digest.
    pub fn step2_measure_soliton_routing(
        &mut self,
        telemetry: &[HcprSolitonRoutingTelemetryEntry],
    ) -> Result<[u8; 32], HcprPolaritonCondensateError> {
        if self.current_flags & FLAG_HCPR_CAVITY_PUMPING_CALIBRATED == 0 {
            return Err(HcprPolaritonCondensateError::InvalidLifecycleOrder {
                expected_flag: FLAG_HCPR_CAVITY_PUMPING_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HcprPolaritonCondensateError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HcprPolaritonCondensateError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HCPR_SOLITON_VELOCITY_KM_S..=MAX_HCPR_SOLITON_VELOCITY_KM_S)
                .contains(&tel.soliton_propagation_velocity_km_s)
            {
                return Err(HcprPolaritonCondensateError::SolitonVelocityOutOfBounds {
                    velocity_km_s: tel.soliton_propagation_velocity_km_s,
                });
            }
            if !(MIN_HCPR_SWITCHING_ENERGY_AJ..=MAX_HCPR_SWITCHING_ENERGY_AJ)
                .contains(&tel.switching_energy_attojoules)
            {
                return Err(HcprPolaritonCondensateError::SwitchingEnergyOutOfBounds {
                    energy_aj: tel.switching_energy_attojoules,
                });
            }
            if !(MIN_HCPR_EXTINCTION_RATIO_PERMILLE..=MAX_HCPR_EXTINCTION_RATIO_PERMILLE)
                .contains(&tel.extinction_ratio_permille)
            {
                return Err(HcprPolaritonCondensateError::ExtinctionRatioOutOfBounds {
                    extinction_permille: tel.extinction_ratio_permille,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.channel_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.soliton_propagation_velocity_km_s.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.switching_energy_attojoules.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.extinction_ratio_permille.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.soliton_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HCPR_SOLITON_ROUTING_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hcpr_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HcprPolaritonCondensateDescriptor, [u8; 240]), HcprPolaritonCondensateError> {
        if self.current_flags
            & (FLAG_HCPR_CAVITY_PUMPING_CALIBRATED | FLAG_HCPR_SOLITON_ROUTING_MEASURED)
            != (FLAG_HCPR_CAVITY_PUMPING_CALIBRATED | FLAG_HCPR_SOLITON_ROUTING_MEASURED)
        {
            return Err(HcprPolaritonCondensateError::InvalidLifecycleOrder {
                expected_flag: FLAG_HCPR_SOLITON_ROUTING_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HcprPolaritonCondensateError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HcprPolaritonCondensateError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HCPR_LATENCY_NS {
            return Err(HcprPolaritonCondensateError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_rabi_splitting_energy_mev = (self
            .calibrations
            .iter()
            .map(|c| c.rabi_splitting_energy_mev as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_condensation_threshold_u_w = (self
            .calibrations
            .iter()
            .map(|c| c.condensation_threshold_u_w as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_bistability_hysteresis_width_permille = (self
            .calibrations
            .iter()
            .map(|c| c.bistability_hysteresis_width_permille as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_soliton_propagation_velocity_km_s = (self
            .telemetry
            .iter()
            .map(|t| t.soliton_propagation_velocity_km_s as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_switching_energy_attojoules = (self
            .telemetry
            .iter()
            .map(|t| t.switching_energy_attojoules as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_extinction_ratio_permille = (self
            .telemetry
            .iter()
            .map(|t| t.extinction_ratio_permille as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HCPR_STATE_LATCHED | FLAG_HCPR_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.cavity_merkle_root);
        post_state_buf.extend_from_slice(&self.soliton_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HcprPolaritonCondensateDescriptor {
            magic: HCPR_POLARITON_CONDENSATE_MAGIC,
            version: HCPR_POLARITON_CONDENSATE_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_channel_count: self.calibrations.len() as u32,
            mean_rabi_splitting_energy_mev,
            mean_condensation_threshold_u_w,
            mean_bistability_hysteresis_width_permille,
            mean_soliton_propagation_velocity_km_s,
            mean_switching_energy_attojoules,
            mean_extinction_ratio_permille,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            cavity_calibration_merkle_root: self.cavity_merkle_root,
            soliton_routing_digest: self.soliton_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Full lifecycle convenience execution function.
    pub fn execute_full_hcpr_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HcprCavityPumpingCalibrationEntry],
        telemetry: &[HcprSolitonRoutingTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HcprPolaritonCondensateDescriptor, [u8; 240]), HcprPolaritonCondensateError> {
        self.step1_calibrate_cavity_pumping(profile_id, calibrations)?;
        self.step2_measure_soliton_routing(telemetry)?;
        self.step3_latch_hcpr_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create synthetic valid test node identities.
pub fn make_test_hcpr_node(id_byte: u8) -> [u8; 32] {
    let mut node = [0u8; 32];
    node[0] = id_byte;
    node[15] = id_byte.wrapping_mul(7);
    node[31] = id_byte.wrapping_add(13);
    node
}

// ============================================================================
// UNIT TESTS (3 IN-FILE TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hcpr_polariton_condensate_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcprPolaritonCondensateEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hcpr_node(0x11);
        let rx = make_test_hcpr_node(0x22);

        let calibrations = vec![
            HcprCavityPumpingCalibrationEntry {
                channel_index: 0,
                rabi_splitting_energy_mev: 80,
                condensation_threshold_u_w: 1_200,
                bistability_hysteresis_width_permille: 350,
            },
            HcprCavityPumpingCalibrationEntry {
                channel_index: 1,
                rabi_splitting_energy_mev: 120,
                condensation_threshold_u_w: 1_800,
                bistability_hysteresis_width_permille: 450,
            },
        ];

        let telemetry = vec![
            HcprSolitonRoutingTelemetryEntry {
                channel_index: 0,
                soliton_propagation_velocity_km_s: 2_500,
                switching_energy_attojoules: 15,
                extinction_ratio_permille: 920,
            },
            HcprSolitonRoutingTelemetryEntry {
                channel_index: 1,
                soliton_propagation_velocity_km_s: 3_500,
                switching_energy_attojoules: 25,
                extinction_ratio_permille: 960,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hcpr_lifecycle(
                PROFILE_PEROVSKITE_MICROCAVITY_ROOM_TEMP_POLARITON,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("HCPR lifecycle must succeed");

        assert_eq!(wire.len(), HCPR_POLARITON_CONDENSATE_WIRE_LEN);
        assert_eq!(
            std::mem::size_of::<HcprPolaritonCondensateDescriptor>(),
            240
        );
        assert_eq!(desc.magic, HCPR_POLARITON_CONDENSATE_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_HCPR_STAGES);
        assert_eq!(desc.evaluated_channel_count, 2);
        assert_eq!(desc.mean_rabi_splitting_energy_mev, 100);
        assert_eq!(desc.mean_condensation_threshold_u_w, 1_500);
        assert_eq!(desc.mean_bistability_hysteresis_width_permille, 400);
        assert_eq!(desc.mean_soliton_propagation_velocity_km_s, 3_000);
        assert_eq!(desc.mean_switching_energy_attojoules, 20);
        assert_eq!(desc.mean_extinction_ratio_permille, 940);

        let decoded = HcprPolaritonCondensateDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hcpr_polariton_condensate_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcprPolaritonCondensateEngine::new(10).with_auth_key(auth_key);
        let tx = make_test_hcpr_node(0x33);
        let rx = make_test_hcpr_node(0x44);

        // Invalid profile
        let err = engine.step1_calibrate_cavity_pumping(5, &[]);
        assert!(matches!(
            err,
            Err(HcprPolaritonCondensateError::InvalidProfileId { profile_id: 5 })
        ));

        // Empty calibrations
        let err = engine.step1_calibrate_cavity_pumping(
            PROFILE_ZNO_WIDE_BANDGAP_EXCITON_POLARITON_CONDENSATE,
            &[],
        );
        assert!(matches!(
            err,
            Err(HcprPolaritonCondensateError::EmptyCalibrationEntries)
        ));

        // Rabi splitting out of bounds
        let bad_cals = vec![HcprCavityPumpingCalibrationEntry {
            channel_index: 0,
            rabi_splitting_energy_mev: 5, // Below MIN 10
            condensation_threshold_u_w: 1_000,
            bistability_hysteresis_width_permille: 200,
        }];
        let err = engine.step1_calibrate_cavity_pumping(
            PROFILE_ZNO_WIDE_BANDGAP_EXCITON_POLARITON_CONDENSATE,
            &bad_cals,
        );
        assert!(matches!(
            err,
            Err(HcprPolaritonCondensateError::RabiSplittingOutOfBounds { rabi_mev: 5 })
        ));

        // Out of order step 2 before step 1
        let mut fresh_engine = HcprPolaritonCondensateEngine::new(0);
        let err = fresh_engine.step2_measure_soliton_routing(&[]);
        assert!(matches!(
            err,
            Err(HcprPolaritonCondensateError::InvalidLifecycleOrder { .. })
        ));

        // Epoch rollback / non-monotonic
        let good_cals = vec![HcprCavityPumpingCalibrationEntry {
            channel_index: 0,
            rabi_splitting_energy_mev: 50,
            condensation_threshold_u_w: 500,
            bistability_hysteresis_width_permille: 200,
        }];
        let good_tel = vec![HcprSolitonRoutingTelemetryEntry {
            channel_index: 0,
            soliton_propagation_velocity_km_s: 1_000,
            switching_energy_attojoules: 50,
            extinction_ratio_permille: 900,
        }];
        let mut ep_engine = HcprPolaritonCondensateEngine::new(10);
        ep_engine
            .step1_calibrate_cavity_pumping(1, &good_cals)
            .unwrap();
        ep_engine.step2_measure_soliton_routing(&good_tel).unwrap();
        let err = ep_engine.step3_latch_hcpr_state(10, &tx, &rx);
        assert!(matches!(
            err,
            Err(HcprPolaritonCondensateError::NonMonotonicEpoch {
                last_epoch: 10,
                proposed: 10
            })
        ));

        // Endpoint collision
        let err = ep_engine.step3_latch_hcpr_state(11, &tx, &tx);
        assert!(matches!(
            err,
            Err(HcprPolaritonCondensateError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_hcpr_polariton_condensate_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcprPolaritonCondensateEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hcpr_node(0xAA);
        let rx = make_test_hcpr_node(0xBB);

        let calibrations = vec![HcprCavityPumpingCalibrationEntry {
            channel_index: 0,
            rabi_splitting_energy_mev: 75,
            condensation_threshold_u_w: 2_000,
            bistability_hysteresis_width_permille: 300,
        }];

        let telemetry = vec![HcprSolitonRoutingTelemetryEntry {
            channel_index: 0,
            soliton_propagation_velocity_km_s: 4_000,
            switching_energy_attojoules: 10,
            extinction_ratio_permille: 950,
        }];

        let (_desc, wire) = engine
            .execute_full_hcpr_lifecycle(
                PROFILE_TMD_MONOLAYER_COUPLED_CHIRAL_SOLITON_ROUTER,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        let tamper_offsets: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Evaluated channels
            16,  // Mean Rabi splitting
            28,  // Mean soliton velocity
            40,  // Latency ns
            48,  // Tx master
            80,  // Rx target
            112, // Cavity Merkle root
            144, // Soliton digest
            176, // Latched post-state root
            208, // Keyed BLAKE3 MAC byte 0
            239, // Keyed BLAKE3 MAC byte 31
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            let result = HcprPolaritonCondensateDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must be rejected, got: {result:?}"
            );
        }
    }
}
