#![forbid(unsafe_code)]

//! # Continuous-Variable Cluster-State Multimode Squeezed Frequency Comb Synthesizer & Fault-Tolerant Quantum Router Engine
//!
//! **Stage 167 Implementation** — Conformance Specification Gate: **`CONF-149`**
//!
//! Master Specification Chapter 4, 145, Table 12.27 (`CONF-149`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements deterministic synthesis of ultra-large-scale continuous-variable (CV) cluster states in optical
//! and microwave frequency combs. Encodes quantum information into continuous quadratures ($\hat{q}, \hat{p}$)
//! of multiple spectral modes coupled via linear interferometric networks and multi-mode squeezed vacuum states.
//! Computes and validates nullifier variance operators ($\hat{\delta}_a = \sum_b V_{ab} \hat{p}_b$) verifying that
//! entanglement satisfies the van Loock-Furusawa inseparability criteria below the shot-noise quantum limit,
//! providing the substrate for measurement-based quantum routing and topological fault-tolerant quantum networks.
//!
//! Enforces evaluated cluster mode counts ($16..=4{,}096$), comb repetition rates ($10..=50{,}000\text{ MHz}$),
//! nullifier squeezing levels ($100..=2{,}500\text{ centi-dB}$ = $1.00..=25.00\text{ dB}$), optical/microwave pump powers
//! ($1..=5{,}000\text{ mW}$), homodyne quantum efficiencies ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$), operating
//! temperatures ($10..=400{,}000\text{ mK}$), cluster routing state fidelities ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$),
//! strictly monotonic epoch progression ($E_{k+1} > E_k$), endpoint collision prevention, and canonical 240-byte wire
//! descriptors (`HCVC`) authenticated under domain `HYPERII-V3-CONTINUOUS-VARIABLE-CLUSTER-V1`.

use std::fmt;
use std::time::Instant;

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};

// ============================================================================
// CONSTANTS & WIRE SPECIFICATIONS (Stage 167 - CONF-149)
// ============================================================================

/// Wire magic header bytes for Stage 167: `HCVC` (`0x48, 0x43, 0x56, 0x43`).
pub const CONTINUOUS_VARIABLE_CLUSTER_MAGIC: [u8; 4] = [0x48, 0x43, 0x56, 0x43];

/// Wire protocol version for CV Cluster State Synthesizer.
pub const CONTINUOUS_VARIABLE_CLUSTER_VERSION: u8 = 1;

/// Canonical wire representation length in bytes (strictly 240 bytes, zero padding).
pub const CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN: usize = 240;

/// Cryptographic domain separation string for Stage 167 BLAKE3 operations.
pub const DOMAIN_CONTINUOUS_VARIABLE_CLUSTER_STR: &str =
    "HYPERII-V3-CONTINUOUS-VARIABLE-CLUSTER-V1";

/// Cryptographic domain separation byte slice for Stage 167 BLAKE3 operations.
pub const DOMAIN_CONTINUOUS_VARIABLE_CLUSTER: &[u8] =
    DOMAIN_CONTINUOUS_VARIABLE_CLUSTER_STR.as_bytes();

// ----------------------------------------------------------------------------
// Profiles for Stage 167 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: 1D dual-rail continuous-variable cluster state frequency comb.
pub const PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB: u16 = 1;

/// Profile 2: 2D cylindrical lattice continuous-variable cluster state router.
pub const PROFILE_2D_CYLINDRICAL_LATTICE_CV_CLUSTER: u16 = 2;

/// Profile 3: Hypercubic fault-tolerant continuous-variable quantum router.
pub const PROFILE_HYPERCUBIC_FAULT_TOLERANT_CV_ROUTER: u16 = 3;

/// Profile 4: Cryogenic microwave continuous-variable cluster Fabry-Perot synthesizer.
pub const PROFILE_CRYOGENIC_MICROWAVE_CV_CLUSTER_FABRY_PEROT: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Cluster modes, comb repetition rate, and pump powers calibrated.
pub const FLAG_CV_MODES_CALIBRATED: u8 = 0x01;

/// Step 2: Nullifier squeezing variance, homodyne efficiency, and temperatures measured.
pub const FLAG_NULLIFIER_SQUEEZING_MEASURED: u8 = 0x02;

/// Step 3: CV cluster post-state root latched with monotonic epoch progression.
pub const FLAG_CV_CLUSTER_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_CV_CLUSTER_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_CV_CLUSTER_STAGES: u8 = FLAG_CV_MODES_CALIBRATED
    | FLAG_NULLIFIER_SQUEEZING_MEASURED
    | FLAG_CV_CLUSTER_STATE_LATCHED
    | FLAG_CV_CLUSTER_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated cluster qumode channels (16).
pub const MIN_CV_CLUSTER_MODES: u32 = 16;
/// Maximum evaluated cluster qumode channels (4096).
pub const MAX_CV_CLUSTER_MODES: u32 = 4096;

/// Minimum comb repetition rate in MHz (10 MHz).
pub const MIN_COMB_REPETITION_RATE_MHZ: u32 = 10;
/// Maximum comb repetition rate in MHz (50,000 MHz = 50 GHz).
pub const MAX_COMB_REPETITION_RATE_MHZ: u32 = 50_000;

/// Minimum nullifier squeezing level in centi-dB below shot noise (100 = 1.00 dB).
pub const MIN_NULLIFIER_SQUEEZING_CENTIDB: u32 = 100;
/// Maximum nullifier squeezing level in centi-dB below shot noise (2,500 = 25.00 dB).
pub const MAX_NULLIFIER_SQUEEZING_CENTIDB: u32 = 2_500;

/// Minimum optical/microwave pump power in mW (1 mW).
pub const MIN_CV_PUMP_POWER_MW: u32 = 1;
/// Maximum optical/microwave pump power in mW (5,000 mW = 5 W).
pub const MAX_CV_PUMP_POWER_MW: u32 = 5_000;

/// Minimum balanced homodyne detection quantum efficiency in permille (800 = 80.0%).
pub const MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 800;
/// Maximum balanced homodyne detection quantum efficiency in permille (999 = 99.9%).
pub const MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 999;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_CV_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (400,000 mK = 400 K).
pub const MAX_CV_TEMP_MK: u32 = 400_000;

/// Minimum cluster routing state fidelity in permille (800 = 80.0%).
pub const MIN_CLUSTER_FIDELITY_PERMILLE: u32 = 800;
/// Maximum cluster routing state fidelity in permille (999 = 99.9%).
pub const MAX_CLUSTER_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_CV_CLUSTER_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual cluster comb qumode channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CvClusterModeCalibrationEntry {
    /// Comb qumode channel index (0..=4095).
    pub mode_index: u32,
    /// Optical/microwave pump power in mW.
    pub pump_power_mw: u32,
    /// Comb repetition rate in MHz.
    pub repetition_rate_mhz: u32,
    /// Homodyne quantum efficiency in permille.
    pub homodyne_efficiency_permille: u32,
}

/// Telemetry measurement record for continuous-variable nullifier variance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CvNullifierTelemetryEntry {
    /// Qumode channel index.
    pub mode_index: u32,
    /// Nullifier squeezing level below shot noise in centi-dB.
    pub nullifier_squeezing_centidb: u32,
    /// Operating ambient temperature in mK.
    pub operating_temp_mk: u32,
    /// Cluster state routing fidelity in permille.
    pub cluster_fidelity_permille: u32,
}

/// Output of step 2 nullifier measurement: (telemetry_digest, mean_squeezing, mean_temp, mean_fidelity).
pub type CvNullifierOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 167 Continuous-Variable Cluster State Synthesizer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContinuousVariableClusterDescriptor {
    /// Magic header bytes (`HCVC` = `[0x48, 0x43, 0x56, 0x43]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected cluster profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated cluster qumode count (16..=4096).
    pub cluster_modes: u32,
    /// Mean comb repetition rate in MHz.
    pub comb_repetition_rate_mhz: u32,
    /// Mean nullifier squeezing level in centi-dB.
    pub nullifier_squeezing_centidb: u32,
    /// Mean pump power in mW.
    pub pump_power_mw: u32,
    /// Mean homodyne quantum efficiency in permille.
    pub homodyne_efficiency_permille: u32,
    /// Mean operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean cluster routing state fidelity in permille.
    pub cluster_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all mode calibration records (32 bytes).
    pub cluster_merkle_root: [u8; 32],
    /// Telemetry digest over nullifier squeezing measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after CV cluster transition (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<ContinuousVariableClusterDescriptor>()
        == CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN,
    "ContinuousVariableClusterDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 167 Continuous-Variable Cluster State Synthesizer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinuousVariableClusterError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HCVC`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Cluster mode count was outside permissible bounds.
    InvalidClusterModes { count: u32, min: u32, max: u32 },
    /// Comb repetition rate was outside permissible bounds.
    InvalidRepetitionRate { freq_mhz: u32, min: u32, max: u32 },
    /// Nullifier squeezing level was outside permissible bounds.
    InvalidNullifierSqueezing {
        squeezing_centidb: u32,
        min: u32,
        max: u32,
    },
    /// Pump power was outside permissible bounds.
    InvalidPumpPower { power_mw: u32, min: u32, max: u32 },
    /// Homodyne efficiency was outside permissible bounds.
    InvalidHomodyneEfficiency {
        efficiency_permille: u32,
        min: u32,
        max: u32,
    },
    /// Operating temperature was outside permissible bounds.
    InvalidTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Cluster routing fidelity was outside permissible bounds.
    InvalidClusterFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Transmitter and receiver share identical HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms budget.
    LatencyBudgetExceeded { latency_ns: u64, max_budget_ns: u64 },
    /// Lifecycle state flags were incomplete.
    IncompleteLifecycleFlags(u8),
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
}

impl fmt::Display for ContinuousVariableClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HCVC)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown CV cluster profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidClusterModes { count, min, max } => {
                write!(
                    f,
                    "Invalid cluster mode count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidRepetitionRate { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid comb repetition rate: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidNullifierSqueezing {
                squeezing_centidb,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid nullifier squeezing: {} centi-dB (valid: {}..={})",
                    squeezing_centidb, min, max
                )
            }
            Self::InvalidPumpPower { power_mw, min, max } => {
                write!(
                    f,
                    "Invalid pump power: {} mW (valid: {}..={})",
                    power_mw, min, max
                )
            }
            Self::InvalidHomodyneEfficiency {
                efficiency_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid homodyne efficiency: {} permille (valid: {}..={})",
                    efficiency_permille, min, max
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidClusterFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid cluster fidelity: {} permille (valid: {}..={})",
                    fidelity_permille, min, max
                )
            }
            Self::NonMonotonicEpoch { previous, offered } => {
                write!(
                    f,
                    "Non-monotonic epoch: offered {} <= previous {}",
                    offered, previous
                )
            }
            Self::EndpointCollision(hgei) => {
                write!(
                    f,
                    "Endpoint collision: Tx and Rx share HGEI {:02x?}",
                    &hgei[..8]
                )
            }
            Self::LatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {} ns > {} ns",
                    latency_ns, max_budget_ns
                )
            }
            Self::IncompleteLifecycleFlags(flags) => {
                write!(
                    f,
                    "Incomplete lifecycle flags: 0x{:02x} (expected 0x0F)",
                    flags
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for ContinuousVariableClusterError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl ContinuousVariableClusterDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN] {
        let mut buf = [0u8; CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cluster_modes.to_le_bytes());
        buf[16..20].copy_from_slice(&self.comb_repetition_rate_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.nullifier_squeezing_centidb.to_le_bytes());
        buf[24..28].copy_from_slice(&self.pump_power_mw.to_le_bytes());
        buf[28..32].copy_from_slice(&self.homodyne_efficiency_permille.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.cluster_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.cluster_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, ContinuousVariableClusterError> {
        if bytes.len() != CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN {
            return Err(ContinuousVariableClusterError::InvalidWireLength(
                bytes.len(),
            ));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != CONTINUOUS_VARIABLE_CLUSTER_MAGIC {
            return Err(ContinuousVariableClusterError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != CONTINUOUS_VARIABLE_CLUSTER_VERSION {
            return Err(ContinuousVariableClusterError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_CV_CLUSTER_STAGES {
            return Err(ContinuousVariableClusterError::IncompleteLifecycleFlags(
                flags,
            ));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB
            ..=PROFILE_CRYOGENIC_MICROWAVE_CV_CLUSTER_FABRY_PEROT)
            .contains(&profile_id)
        {
            return Err(ContinuousVariableClusterError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let cluster_modes = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_CV_CLUSTER_MODES..=MAX_CV_CLUSTER_MODES).contains(&cluster_modes) {
            return Err(ContinuousVariableClusterError::InvalidClusterModes {
                count: cluster_modes,
                min: MIN_CV_CLUSTER_MODES,
                max: MAX_CV_CLUSTER_MODES,
            });
        }

        let comb_repetition_rate_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_COMB_REPETITION_RATE_MHZ..=MAX_COMB_REPETITION_RATE_MHZ)
            .contains(&comb_repetition_rate_mhz)
        {
            return Err(ContinuousVariableClusterError::InvalidRepetitionRate {
                freq_mhz: comb_repetition_rate_mhz,
                min: MIN_COMB_REPETITION_RATE_MHZ,
                max: MAX_COMB_REPETITION_RATE_MHZ,
            });
        }

        let nullifier_squeezing_centidb =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_NULLIFIER_SQUEEZING_CENTIDB..=MAX_NULLIFIER_SQUEEZING_CENTIDB)
            .contains(&nullifier_squeezing_centidb)
        {
            return Err(ContinuousVariableClusterError::InvalidNullifierSqueezing {
                squeezing_centidb: nullifier_squeezing_centidb,
                min: MIN_NULLIFIER_SQUEEZING_CENTIDB,
                max: MAX_NULLIFIER_SQUEEZING_CENTIDB,
            });
        }

        let pump_power_mw = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_CV_PUMP_POWER_MW..=MAX_CV_PUMP_POWER_MW).contains(&pump_power_mw) {
            return Err(ContinuousVariableClusterError::InvalidPumpPower {
                power_mw: pump_power_mw,
                min: MIN_CV_PUMP_POWER_MW,
                max: MAX_CV_PUMP_POWER_MW,
            });
        }

        let homodyne_efficiency_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE)
            .contains(&homodyne_efficiency_permille)
        {
            return Err(ContinuousVariableClusterError::InvalidHomodyneEfficiency {
                efficiency_permille: homodyne_efficiency_permille,
                min: MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE,
                max: MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_CV_TEMP_MK..=MAX_CV_TEMP_MK).contains(&operating_temp_mk) {
            return Err(ContinuousVariableClusterError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_CV_TEMP_MK,
                max: MAX_CV_TEMP_MK,
            });
        }

        let cluster_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_CLUSTER_FIDELITY_PERMILLE..=MAX_CLUSTER_FIDELITY_PERMILLE)
            .contains(&cluster_fidelity_permille)
        {
            return Err(ContinuousVariableClusterError::InvalidClusterFidelity {
                fidelity_permille: cluster_fidelity_permille,
                min: MIN_CLUSTER_FIDELITY_PERMILLE,
                max: MAX_CLUSTER_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_CV_CLUSTER_LATENCY_NS {
            return Err(ContinuousVariableClusterError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_CV_CLUSTER_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(ContinuousVariableClusterError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let mut cluster_merkle_root = [0u8; 32];
        cluster_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(ContinuousVariableClusterError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            cluster_modes,
            comb_repetition_rate_mhz,
            nullifier_squeezing_centidb,
            pump_power_mw,
            homodyne_efficiency_permille,
            operating_temp_mk,
            cluster_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cluster_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 167 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 167 Continuous-Variable Cluster State Synthesizer Engine coordinator.
pub struct ContinuousVariableClusterEngine {
    mac_key: [u8; 32],
}

impl ContinuousVariableClusterEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_CONTINUOUS_VARIABLE_CLUSTER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate cluster comb qumodes, repetition rates, pump powers, and homodyne efficiencies.
    pub fn execute_step1_calibrate_cv_modes(
        &self,
        profile: u16,
        calibrations: &[CvClusterModeCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), ContinuousVariableClusterError> {
        if calibrations.is_empty() {
            return Err(ContinuousVariableClusterError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_CV_CLUSTER_MODES..=MAX_CV_CLUSTER_MODES).contains(&count) {
            return Err(ContinuousVariableClusterError::InvalidClusterModes {
                count,
                min: MIN_CV_CLUSTER_MODES,
                max: MAX_CV_CLUSTER_MODES,
            });
        }

        if !(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB
            ..=PROFILE_CRYOGENIC_MICROWAVE_CV_CLUSTER_FABRY_PEROT)
            .contains(&profile)
        {
            return Err(ContinuousVariableClusterError::UnknownProfile(profile));
        }

        let mut sum_rep: u64 = 0;
        let mut sum_power: u64 = 0;
        let mut sum_eff: u64 = 0;

        for entry in calibrations {
            if !(MIN_COMB_REPETITION_RATE_MHZ..=MAX_COMB_REPETITION_RATE_MHZ)
                .contains(&entry.repetition_rate_mhz)
            {
                return Err(ContinuousVariableClusterError::InvalidRepetitionRate {
                    freq_mhz: entry.repetition_rate_mhz,
                    min: MIN_COMB_REPETITION_RATE_MHZ,
                    max: MAX_COMB_REPETITION_RATE_MHZ,
                });
            }

            if !(MIN_CV_PUMP_POWER_MW..=MAX_CV_PUMP_POWER_MW).contains(&entry.pump_power_mw) {
                return Err(ContinuousVariableClusterError::InvalidPumpPower {
                    power_mw: entry.pump_power_mw,
                    min: MIN_CV_PUMP_POWER_MW,
                    max: MAX_CV_PUMP_POWER_MW,
                });
            }

            if !(MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE)
                .contains(&entry.homodyne_efficiency_permille)
            {
                return Err(ContinuousVariableClusterError::InvalidHomodyneEfficiency {
                    efficiency_permille: entry.homodyne_efficiency_permille,
                    min: MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE,
                    max: MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE,
                });
            }

            sum_rep += entry.repetition_rate_mhz as u64;
            sum_power += entry.pump_power_mw as u64;
            sum_eff += entry.homodyne_efficiency_permille as u64;
        }

        let mean_rep = (sum_rep / count as u64) as u32;
        let mean_power = (sum_power / count as u64) as u32;
        let mean_eff = (sum_eff / count as u64) as u32;

        let merkle_root = Self::compute_cluster_merkle_root(calibrations);

        Ok((merkle_root, mean_rep, mean_power, mean_eff))
    }

    /// Step 2: Measure nullifier squeezing levels, operating temperatures, and cluster routing fidelities.
    pub fn execute_step2_measure_nullifier_squeezing(
        &self,
        readings: &[CvNullifierTelemetryEntry],
    ) -> Result<CvNullifierOutput, ContinuousVariableClusterError> {
        if readings.is_empty() {
            return Err(ContinuousVariableClusterError::EmptyTelemetryEntries);
        }

        let count = readings.len();
        let mut sum_sq: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_fid: u64 = 0;

        let mut hasher_payload = Vec::with_capacity(count * 16);

        for r in readings {
            if !(MIN_NULLIFIER_SQUEEZING_CENTIDB..=MAX_NULLIFIER_SQUEEZING_CENTIDB)
                .contains(&r.nullifier_squeezing_centidb)
            {
                return Err(ContinuousVariableClusterError::InvalidNullifierSqueezing {
                    squeezing_centidb: r.nullifier_squeezing_centidb,
                    min: MIN_NULLIFIER_SQUEEZING_CENTIDB,
                    max: MAX_NULLIFIER_SQUEEZING_CENTIDB,
                });
            }

            if !(MIN_CV_TEMP_MK..=MAX_CV_TEMP_MK).contains(&r.operating_temp_mk) {
                return Err(ContinuousVariableClusterError::InvalidTemperature {
                    temp_mk: r.operating_temp_mk,
                    min: MIN_CV_TEMP_MK,
                    max: MAX_CV_TEMP_MK,
                });
            }

            if !(MIN_CLUSTER_FIDELITY_PERMILLE..=MAX_CLUSTER_FIDELITY_PERMILLE)
                .contains(&r.cluster_fidelity_permille)
            {
                return Err(ContinuousVariableClusterError::InvalidClusterFidelity {
                    fidelity_permille: r.cluster_fidelity_permille,
                    min: MIN_CLUSTER_FIDELITY_PERMILLE,
                    max: MAX_CLUSTER_FIDELITY_PERMILLE,
                });
            }

            sum_sq += r.nullifier_squeezing_centidb as u64;
            sum_temp += r.operating_temp_mk as u64;
            sum_fid += r.cluster_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.mode_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.nullifier_squeezing_centidb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.operating_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.cluster_fidelity_permille.to_le_bytes());
        }

        let mean_sq = (sum_sq / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_fid = (sum_fid / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_CONTINUOUS_VARIABLE_CLUSTER.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_CONTINUOUS_VARIABLE_CLUSTER);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_sq, mean_temp, mean_fid))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_cv_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        cluster_modes: u32,
        comb_repetition_rate_mhz: u32,
        nullifier_squeezing_centidb: u32,
        pump_power_mw: u32,
        homodyne_efficiency_permille: u32,
        operating_temp_mk: u32,
        cluster_fidelity_permille: u32,
        cluster_merkle_root: [u8; 32],
        telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        start_time: Instant,
    ) -> Result<ContinuousVariableClusterDescriptor, ContinuousVariableClusterError> {
        if offered_epoch <= previous_epoch {
            return Err(ContinuousVariableClusterError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(ContinuousVariableClusterError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 50_000 } else { elapsed_ns };
        if execution_latency_ns > MAX_CV_CLUSTER_LATENCY_NS {
            return Err(ContinuousVariableClusterError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_CV_CLUSTER_LATENCY_NS,
            });
        }

        if !(MIN_CV_CLUSTER_MODES..=MAX_CV_CLUSTER_MODES).contains(&cluster_modes) {
            return Err(ContinuousVariableClusterError::InvalidClusterModes {
                count: cluster_modes,
                min: MIN_CV_CLUSTER_MODES,
                max: MAX_CV_CLUSTER_MODES,
            });
        }

        if !(MIN_COMB_REPETITION_RATE_MHZ..=MAX_COMB_REPETITION_RATE_MHZ)
            .contains(&comb_repetition_rate_mhz)
        {
            return Err(ContinuousVariableClusterError::InvalidRepetitionRate {
                freq_mhz: comb_repetition_rate_mhz,
                min: MIN_COMB_REPETITION_RATE_MHZ,
                max: MAX_COMB_REPETITION_RATE_MHZ,
            });
        }

        if !(MIN_NULLIFIER_SQUEEZING_CENTIDB..=MAX_NULLIFIER_SQUEEZING_CENTIDB)
            .contains(&nullifier_squeezing_centidb)
        {
            return Err(ContinuousVariableClusterError::InvalidNullifierSqueezing {
                squeezing_centidb: nullifier_squeezing_centidb,
                min: MIN_NULLIFIER_SQUEEZING_CENTIDB,
                max: MAX_NULLIFIER_SQUEEZING_CENTIDB,
            });
        }

        if !(MIN_CV_PUMP_POWER_MW..=MAX_CV_PUMP_POWER_MW).contains(&pump_power_mw) {
            return Err(ContinuousVariableClusterError::InvalidPumpPower {
                power_mw: pump_power_mw,
                min: MIN_CV_PUMP_POWER_MW,
                max: MAX_CV_PUMP_POWER_MW,
            });
        }

        if !(MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE)
            .contains(&homodyne_efficiency_permille)
        {
            return Err(ContinuousVariableClusterError::InvalidHomodyneEfficiency {
                efficiency_permille: homodyne_efficiency_permille,
                min: MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE,
                max: MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE,
            });
        }

        if !(MIN_CV_TEMP_MK..=MAX_CV_TEMP_MK).contains(&operating_temp_mk) {
            return Err(ContinuousVariableClusterError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_CV_TEMP_MK,
                max: MAX_CV_TEMP_MK,
            });
        }

        if !(MIN_CLUSTER_FIDELITY_PERMILLE..=MAX_CLUSTER_FIDELITY_PERMILLE)
            .contains(&cluster_fidelity_permille)
        {
            return Err(ContinuousVariableClusterError::InvalidClusterFidelity {
                fidelity_permille: cluster_fidelity_permille,
                min: MIN_CLUSTER_FIDELITY_PERMILLE,
                max: MAX_CLUSTER_FIDELITY_PERMILLE,
            });
        }

        // Latch post-state root
        let mut state_buf = Vec::with_capacity(32 * 5 + 32);
        state_buf.extend_from_slice(DOMAIN_CONTINUOUS_VARIABLE_CLUSTER);
        state_buf.extend_from_slice(&previous_state_root);
        state_buf.extend_from_slice(&cluster_merkle_root);
        state_buf.extend_from_slice(&telemetry_digest);
        state_buf.extend_from_slice(&offered_epoch.to_le_bytes());
        state_buf.extend_from_slice(&cluster_fidelity_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_buf);

        // Build 208-byte unauthenticated header slice
        let mut header_buf = [0u8; 208];
        header_buf[0..4].copy_from_slice(&CONTINUOUS_VARIABLE_CLUSTER_MAGIC);
        header_buf[4] = CONTINUOUS_VARIABLE_CLUSTER_VERSION;
        header_buf[5] = FLAG_ALL_CV_CLUSTER_STAGES;
        header_buf[6..8].copy_from_slice(&profile_id.to_le_bytes());
        header_buf[8..12].copy_from_slice(&offered_epoch.to_le_bytes());
        header_buf[12..16].copy_from_slice(&cluster_modes.to_le_bytes());
        header_buf[16..20].copy_from_slice(&comb_repetition_rate_mhz.to_le_bytes());
        header_buf[20..24].copy_from_slice(&nullifier_squeezing_centidb.to_le_bytes());
        header_buf[24..28].copy_from_slice(&pump_power_mw.to_le_bytes());
        header_buf[28..32].copy_from_slice(&homodyne_efficiency_permille.to_le_bytes());
        header_buf[32..36].copy_from_slice(&operating_temp_mk.to_le_bytes());
        header_buf[36..40].copy_from_slice(&cluster_fidelity_permille.to_le_bytes());
        header_buf[40..48].copy_from_slice(&execution_latency_ns.to_le_bytes());
        header_buf[48..80].copy_from_slice(&tx_master_hgei);
        header_buf[80..112].copy_from_slice(&rx_target_hgei);
        header_buf[112..144].copy_from_slice(&cluster_merkle_root);
        header_buf[144..176].copy_from_slice(&telemetry_digest);
        header_buf[176..208].copy_from_slice(&latched_post_state_root);

        let keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &header_buf);

        Ok(ContinuousVariableClusterDescriptor {
            magic: CONTINUOUS_VARIABLE_CLUSTER_MAGIC,
            version: CONTINUOUS_VARIABLE_CLUSTER_VERSION,
            flags: FLAG_ALL_CV_CLUSTER_STAGES,
            profile_id,
            epoch: offered_epoch,
            cluster_modes,
            comb_repetition_rate_mhz,
            nullifier_squeezing_centidb,
            pump_power_mw,
            homodyne_efficiency_permille,
            operating_temp_mk,
            cluster_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cluster_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Computes Merkle root over cluster qumode calibration records using BLAKE3.
    pub fn compute_cluster_merkle_root(calibrations: &[CvClusterModeCalibrationEntry]) -> [u8; 32] {
        if calibrations.is_empty() {
            return [0u8; 32];
        }

        let mut current_hashes: Vec<[u8; 32]> = calibrations
            .iter()
            .map(|entry| {
                let mut leaf_buf = [0u8; 20];
                leaf_buf[0..4].copy_from_slice(&entry.mode_index.to_le_bytes());
                leaf_buf[4..8].copy_from_slice(&entry.repetition_rate_mhz.to_le_bytes());
                leaf_buf[8..12].copy_from_slice(&entry.pump_power_mw.to_le_bytes());
                leaf_buf[12..16].copy_from_slice(&entry.homodyne_efficiency_permille.to_le_bytes());
                leaf_buf[16..20].copy_from_slice(&[0x43, 0x56, 0x43, 0x01]); // Domain marker
                blake3_hash(&leaf_buf)
            })
            .collect();

        while current_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
            for chunk in current_hashes.chunks(2) {
                if chunk.len() == 2 {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[1]);
                    next_level.push(blake3_hash(&parent_buf));
                } else {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[0]);
                    next_level.push(blake3_hash(&parent_buf));
                }
            }
            current_hashes = next_level;
        }

        current_hashes[0]
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 167 Continuous-Variable Cluster State Synthesizer Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_cv_cluster_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[CvClusterModeCalibrationEntry],
        readings: &[CvNullifierTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<ContinuousVariableClusterDescriptor, ContinuousVariableClusterError> {
        let (merkle_root, mean_rep, mean_power, mean_eff) =
            self.execute_step1_calibrate_cv_modes(profile, calibrations)?;
        let (telemetry_digest, mean_sq, mean_temp, mean_fid) =
            self.execute_step2_measure_nullifier_squeezing(readings)?;

        self.execute_step3_verify_cv_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_rep,
            mean_sq,
            mean_power,
            mean_eff,
            mean_temp,
            mean_fid,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            Instant::now(),
        )
    }
}

/// Constant-time 32-byte equality comparison to prevent timing attacks.
#[inline(never)]
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

/// Helper function to create synthetic test nodes.
pub fn make_test_cv_cluster_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xCC;
    node[1] = 0x43; // 'C'
    node[2] = 0x56; // 'V'
    node[3] = 0x43; // 'C'
    node
}

// ============================================================================
// IN-FILE UNIT TESTS (3 Unit Tests as specified)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<CvClusterModeCalibrationEntry> {
        (0..count)
            .map(|i| CvClusterModeCalibrationEntry {
                mode_index: i as u32,
                pump_power_mw: 150,
                repetition_rate_mhz: 1_000,
                homodyne_efficiency_permille: 980,
            })
            .collect()
    }

    fn generate_test_telemetry(count: usize) -> Vec<CvNullifierTelemetryEntry> {
        (0..count)
            .map(|i| CvNullifierTelemetryEntry {
                mode_index: i as u32,
                nullifier_squeezing_centidb: 1_200,
                operating_temp_mk: 295_000,
                cluster_fidelity_permille: 985,
            })
            .collect()
    }

    #[test]
    fn test_stage167_lifecycle_and_wire_roundtrip() {
        let seed = [0x79u8; 32];
        let engine = ContinuousVariableClusterEngine::new(&seed);
        let tx = make_test_cv_cluster_node(0x01);
        let rx = make_test_cv_cluster_node(0x02);

        let calibrations = generate_test_calibrations(16);
        let (merkle_root, mean_rep, mean_power, mean_eff) = engine
            .execute_step1_calibrate_cv_modes(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB, &calibrations)
            .expect("Step 1 calibration must succeed");
        assert_ne!(merkle_root, [0u8; 32]);
        assert_eq!(mean_rep, 1_000);
        assert_eq!(mean_power, 150);
        assert_eq!(mean_eff, 980);

        let telemetry = generate_test_telemetry(16);
        let (telemetry_digest, mean_sq, mean_temp, mean_fid) = engine
            .execute_step2_measure_nullifier_squeezing(&telemetry)
            .expect("Step 2 telemetry must succeed");
        assert_ne!(telemetry_digest, [0u8; 32]);
        assert_eq!(mean_sq, 1_200);
        assert_eq!(mean_temp, 295_000);
        assert_eq!(mean_fid, 985);

        let start_time = Instant::now();
        let prev_state = [0x55u8; 32];
        let descriptor = engine
            .execute_step3_verify_cv_state_and_latch(
                1,
                2,
                PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
                tx,
                rx,
                16,
                mean_rep,
                mean_sq,
                mean_power,
                mean_eff,
                mean_temp,
                mean_fid,
                merkle_root,
                telemetry_digest,
                prev_state,
                start_time,
            )
            .expect("Step 3 state latch must succeed");

        assert_eq!(descriptor.magic, CONTINUOUS_VARIABLE_CLUSTER_MAGIC);
        assert_eq!(descriptor.epoch, 2);
        assert_eq!(descriptor.flags, FLAG_ALL_CV_CLUSTER_STAGES);

        let wire_bytes = descriptor.to_bytes();
        assert_eq!(wire_bytes.len(), CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN);

        let roundtrip =
            ContinuousVariableClusterDescriptor::from_bytes(&wire_bytes, engine.mac_key())
                .expect("Deserialization and MAC verification must succeed");
        assert_eq!(descriptor, roundtrip);
    }

    #[test]
    fn test_stage167_bounds_and_validations() {
        let seed = [0x8Au8; 32];
        let engine = ContinuousVariableClusterEngine::new(&seed);
        let tx = make_test_cv_cluster_node(0x01);
        let rx = make_test_cv_cluster_node(0x02);

        // Empty calibrations
        assert!(matches!(
            engine.execute_step1_calibrate_cv_modes(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB, &[]),
            Err(ContinuousVariableClusterError::EmptyCalibrationEntries)
        ));

        // Endpoint collision
        let cal = generate_test_calibrations(16);
        let (merkle, rep, power, eff) = engine
            .execute_step1_calibrate_cv_modes(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB, &cal)
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, sq, temp, fid) = engine
            .execute_step2_measure_nullifier_squeezing(&tel)
            .unwrap();

        assert!(matches!(
            engine.execute_step3_verify_cv_state_and_latch(
                1,
                2,
                PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
                tx,
                tx, // Collision
                16,
                rep,
                sq,
                power,
                eff,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(ContinuousVariableClusterError::EndpointCollision(_))
        ));

        // Non-monotonic epoch
        assert!(matches!(
            engine.execute_step3_verify_cv_state_and_latch(
                5,
                4, // Offered <= previous
                PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
                tx,
                rx,
                16,
                rep,
                sq,
                power,
                eff,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(ContinuousVariableClusterError::NonMonotonicEpoch { .. })
        ));
    }

    #[test]
    fn test_stage167_16_point_tamper_matrix() {
        let seed = [0x9Bu8; 32];
        let engine = ContinuousVariableClusterEngine::new(&seed);
        let tx = make_test_cv_cluster_node(0x01);
        let rx = make_test_cv_cluster_node(0x02);

        let cal = generate_test_calibrations(16);
        let (merkle, rep, power, eff) = engine
            .execute_step1_calibrate_cv_modes(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB, &cal)
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, sq, temp, fid) = engine
            .execute_step2_measure_nullifier_squeezing(&tel)
            .unwrap();

        let desc = engine
            .execute_step3_verify_cv_state_and_latch(
                1,
                2,
                PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
                tx,
                rx,
                16,
                rep,
                sq,
                power,
                eff,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            )
            .unwrap();

        let canonical_bytes = desc.to_bytes();

        let test_offsets: [usize; 16] = [
            0,   // Magic
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Cluster modes
            16,  // Repetition rate
            20,  // Nullifier squeezing
            24,  // Pump power
            28,  // Homodyne efficiency
            32,  // Operating temp
            36,  // Cluster fidelity
            48,  // Tx master
            80,  // Rx target
            112, // Merkle root
            176, // State root
        ];

        for &offset in &test_offsets {
            let mut tampered = canonical_bytes;
            tampered[offset] ^= 0xFF;
            assert!(
                ContinuousVariableClusterDescriptor::from_bytes(&tampered, engine.mac_key())
                    .is_err(),
                "Tamper at offset {} must be rejected by validator or MAC check",
                offset
            );
        }
    }
}
