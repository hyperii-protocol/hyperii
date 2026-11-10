#![forbid(unsafe_code)]
//! # Stage 137: Superconducting Josephson Junction Verifiable True Quantum Randomness & Entanglement Beacon Engine
//!
//! Master Specification Chapter 3, 121, Table 11.7 (`CONF-119`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-302`, `ADR-304`, `ADR-338`, `ADR-381`, `ADR-398`).
//!
//! Provides verifiable macroscopic quantum tunneling entropy extraction, Josephson microwave
//! frequency synthesis ($1\text{ GHz}..=1{,}000\text{ GHz}$), cryogenic junction telemetry attestation,
//! and high-fidelity entanglement beacon distribution across distributed quantum nodes and post-quantum
//! cryptographic mesh relays. Enforces SIS, SNS, SQUID, and topological Majorana profile integrity,
//! critical current thresholds ($100..=50{,}000\text{ nA}$), min-entropy bounds ($\ge 950‰$ = $95.0\%$),
//! cryogenic operating temperature limits ($T \le 4.2\text{ K}$ = $4{,}200\text{ mK}$), strictly
//! monotonic beacon epoch progression, and canonical 240-byte wire descriptors (`HJQB`) authenticated
//! under domain `HYPERII-V3-JOSEPHSON-QUANTUM-BEACON-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 137 Josephson Quantum Beacon.
pub const DOMAIN_JOSEPHSON_QUANTUM_BEACON_STR: &str = "HYPERII-V3-JOSEPHSON-QUANTUM-BEACON-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_JOSEPHSON_QUANTUM_BEACON: &[u8] = b"HYPERII-V3-JOSEPHSON-QUANTUM-BEACON-V1";

/// 4-byte wire magic `HJQB` (`[0x48, 0x4A, 0x51, 0x42]`).
pub const JOSEPHSON_QUANTUM_BEACON_MAGIC: [u8; 4] = [0x48, 0x4A, 0x51, 0x42];

/// Canonical wire length for `JosephsonQuantumBeaconDescriptor` (240 bytes).
pub const JOSEPHSON_QUANTUM_BEACON_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const JOSEPHSON_QUANTUM_BEACON_VERSION: u8 = 1;

/// Stage flag bit 0: Macroscopic quantum tunneling sampled and verified against cryogenic thermal limits.
pub const FLAG_MACROSCOPIC_TUNNELING_SAMPLED: u8 = 0x01;
/// Stage flag bit 1: Josephson microwave oscillation synthesized and Shapiro step phase locked.
pub const FLAG_JOSEPHSON_MICROWAVE_SYNTHESIZED: u8 = 0x02;
/// Stage flag bit 2: Verifiable true quantum randomness extracted with min-entropy exceeding 95.0%.
pub const FLAG_QUANTUM_ENTROPY_EXTRACTED: u8 = 0x04;
/// Stage flag bit 3: Josephson entanglement beacon state root latched and epoch progression sealed.
pub const FLAG_JOSEPHSON_BEACON_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_JOSEPHSON_BEACON_STAGES: u8 = FLAG_MACROSCOPIC_TUNNELING_SAMPLED
    | FLAG_JOSEPHSON_MICROWAVE_SYNTHESIZED
    | FLAG_QUANTUM_ENTROPY_EXTRACTED
    | FLAG_JOSEPHSON_BEACON_LATCHED;

/// Beacon Profile 1: Superconductor-Insulator-Superconductor (SIS) Aluminum Oxide (Al/AlOx/Al) junction.
pub const PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION: u16 = 1;
/// Beacon Profile 2: Superconductor-Normal-Superconductor (SNS) Niobium Proximity Microbridge.
pub const PROFILE_SNS_PROXIMITY_MICROBRIDGE: u16 = 2;
/// Beacon Profile 3: Superconducting Quantum Interference Device (SQUID) Flux-Entanglement Array.
pub const PROFILE_SQUID_FLUX_ENTANGLEMENT_ARRAY: u16 = 3;
/// Beacon Profile 4: Topological Majorana Zero-Mode Nanowire Josephson Junction.
pub const PROFILE_TOPOLOGICAL_MAJORANA_JOSEPHSON: u16 = 4;

/// Minimum allowable quantum entropy samples per beacon window (`64`).
pub const MIN_QUANTUM_ENTROPY_SAMPLES: u32 = 64;
/// Maximum allowable quantum entropy samples per beacon window (`65,536`).
pub const MAX_QUANTUM_ENTROPY_SAMPLES: u32 = 65_536;

/// Minimum Josephson oscillation frequency in gigahertz (`1 GHz`).
pub const MIN_JOSEPHSON_FREQ_GHZ: u32 = 1;
/// Maximum Josephson oscillation frequency in gigahertz (`1,000 GHz` = `1.0 THz`).
pub const MAX_JOSEPHSON_FREQ_GHZ: u32 = 1_000;

/// Minimum junction critical current in nanoamperes (`100 nA`).
pub const MIN_CRITICAL_CURRENT_NA: u32 = 100;
/// Maximum junction critical current in nanoamperes (`50,000 nA` = `50.0 µA`).
pub const MAX_CRITICAL_CURRENT_NA: u32 = 50_000;

/// Minimum allowable extracted min-entropy in permille (`950‰` = `95.0%`).
pub const MIN_ENTROPY_PERMILLE: u32 = 950;
/// Maximum allowable extracted min-entropy in permille (`1,000‰` = `100.0%`).
pub const MAX_ENTROPY_PERMILLE: u32 = 1_000;

/// Maximum cryogenic operating temperature in milliKelvin (`4,200 mK` = `4.2 K` liquid helium limit).
pub const MAX_CRYOGENIC_TEMP_MK: u32 = 4_200;

/// Maximum execution latency SLO for Josephson quantum beacon lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_JOSEPHSON_BEACON_LATENCY_NS: u64 = 10_000_000;

/// Individual physical macroscopic quantum tunneling measurement record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JosephsonTunnelingSampleRecord {
    /// Zero-based sample sequence index within epoch.
    pub sample_index: u32,
    /// Measured tunneling voltage in nanovolts (`-50,000..=50,000 nV`).
    pub tunneling_voltage_nv: i32,
    /// Junction gauge-invariant superconducting phase difference in centi-degrees (`-18,000..=18,000 cdeg`).
    pub junction_phase_cdeg: i16,
    /// Applied microwave drive power in dBm (`-120..=0 dBm`).
    pub microwave_power_dbm: i16,
    /// Cryogenic junction physical substrate temperature in milliKelvin ($\le 4{,}200\text{ mK}$).
    pub junction_temp_mk: u32,
    /// Macroscopic tunneling wave-packet commitment digest.
    pub sample_digest: [u8; 32],
}

/// Entanglement beacon witness and microwave frequency synchronization telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntanglementBeaconWitnessEntry {
    /// Zero-based witness entry index.
    pub witness_index: u32,
    /// Magnetic flux bias in milli-flux-quanta permille (`0..=2,000‰` $\Phi_0$).
    pub flux_bias_flux_quantum_permille: u16,
    /// Quantized Shapiro step order integer ($n = 0..=32$).
    pub shapiro_step_order: u16,
    /// Phase-locking residual jitter in femtoseconds ($\le 500{,}000\text{ fs}$).
    pub phase_locking_jitter_fs: u32,
    /// Witness attestation state commitment digest.
    pub witness_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 137 Josephson Quantum Randomness & Entanglement Beacon Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct JosephsonQuantumBeaconDescriptor {
    /// Magic identifier bytes (`HJQB` = `[0x48, 0x4A, 0x51, 0x42]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Josephson beacon profile (`PROFILE_*`, 1..=4).
    pub beacon_profile: u16,
    /// Strictly monotonic beacon epoch counter ($E_{i+1} > E_i$).
    pub beacon_epoch: u32,
    /// Total macroscopic tunneling entropy samples extracted ($64..=65{,}536$).
    pub entropy_samples: u32,
    /// Synthesized Josephson oscillation frequency in gigahertz ($1..=1{,}000\text{ GHz}$).
    pub josephson_freq_ghz: u32,
    /// Junction critical current in nanoamperes ($100..=50{,}000\text{ nA}$).
    pub critical_current_na: u32,
    /// Extracted verifiable min-entropy in permille ($950..=1{,}000‰$).
    pub min_entropy_permille: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the master cryogenic Josephson beacon node.
    pub master_cryogenic_beacon_node_hgei: [u8; 32],
    /// HGEI identity of the target entropy consumer or relay node.
    pub target_entropy_consumer_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all macroscopic tunneling entropy samples.
    pub tunneling_entropy_merkle_root: [u8; 32],
    /// Digest over all microwave frequency synthesis and witness entries.
    pub microwave_synthesis_digest: [u8; 32],
    /// Latched post-beacon state root binding previous epoch and current telemetry.
    pub latched_post_beacon_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for JosephsonQuantumBeaconDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JosephsonQuantumBeaconDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("beacon_profile", &self.beacon_profile)
            .field("beacon_epoch", &self.beacon_epoch)
            .field("entropy_samples", &self.entropy_samples)
            .field("josephson_freq_ghz", &self.josephson_freq_ghz)
            .field("critical_current_na", &self.critical_current_na)
            .field("min_entropy_permille", &self.min_entropy_permille)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "master_cryogenic_beacon_node_hgei",
                &format_args!("{:02X?}...", &self.master_cryogenic_beacon_node_hgei[0..4]),
            )
            .field(
                "target_entropy_consumer_node_hgei",
                &format_args!("{:02X?}...", &self.target_entropy_consumer_node_hgei[0..4]),
            )
            .field(
                "tunneling_entropy_merkle_root",
                &format_args!("{:02X?}...", &self.tunneling_entropy_merkle_root[0..4]),
            )
            .field(
                "microwave_synthesis_digest",
                &format_args!("{:02X?}...", &self.microwave_synthesis_digest[0..4]),
            )
            .field(
                "latched_post_beacon_state_root",
                &format_args!("{:02X?}...", &self.latched_post_beacon_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Josephson Quantum Randomness & Entanglement Beacon Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JosephsonQuantumBeaconError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid beacon profile identifier.
    InvalidBeaconProfile(u16),
    /// Non-monotonic beacon epoch counter.
    NonMonotonicBeaconEpoch { current: u32, proposed: u32 },
    /// Entropy sample count outside allowable bounds.
    InvalidEntropySampleCount { count: usize, min: u32, max: u32 },
    /// Josephson oscillation frequency outside allowable range.
    JosephsonFrequencyOutOfRange {
        actual_ghz: u32,
        min_ghz: u32,
        max_ghz: u32,
    },
    /// Junction critical current outside allowable range.
    CriticalCurrentOutOfRange {
        actual_na: u32,
        min_na: u32,
        max_na: u32,
    },
    /// Extracted min-entropy violates minimum randomness threshold.
    MinEntropyThresholdViolated {
        actual_permille: u32,
        min_permille: u32,
    },
    /// Cryogenic temperature exceeds liquid helium operating limit.
    CryogenicTemperatureExceeded {
        sample_index: u32,
        actual_mk: u32,
        max_mk: u32,
    },
    /// Execution latency exceeds strict SLO budget.
    LatencySloExceeded { elapsed_ns: u64, limit_ns: u64 },
    /// Master beacon node and consumer endpoint are identical.
    IdenticalEndpoints,
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Reserved bytes contain non-zero data.
    NonZeroReservedBytes,
}

impl fmt::Display for JosephsonQuantumBeaconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid magic bytes: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteFlags(fl) => write!(f, "Incomplete lifecycle flags: 0x{fl:02X}"),
            Self::InvalidBeaconProfile(p) => write!(f, "Invalid beacon profile: {p}"),
            Self::NonMonotonicBeaconEpoch { current, proposed } => write!(
                f,
                "Non-monotonic beacon epoch: proposed {proposed} <= current {current}"
            ),
            Self::InvalidEntropySampleCount { count, min, max } => {
                write!(
                    f,
                    "Entropy sample count {count} out of bounds [{min}..={max}]"
                )
            }
            Self::JosephsonFrequencyOutOfRange {
                actual_ghz,
                min_ghz,
                max_ghz,
            } => {
                write!(
                    f,
                    "Josephson frequency {actual_ghz} GHz out of bounds [{min_ghz}..={max_ghz} GHz]"
                )
            }
            Self::CriticalCurrentOutOfRange {
                actual_na,
                min_na,
                max_na,
            } => {
                write!(
                    f,
                    "Critical current {actual_na} nA out of bounds [{min_na}..={max_na} nA]"
                )
            }
            Self::MinEntropyThresholdViolated {
                actual_permille,
                min_permille,
            } => {
                write!(
                    f,
                    "Min-entropy {actual_permille}‰ below minimum threshold {min_permille}‰"
                )
            }
            Self::CryogenicTemperatureExceeded {
                sample_index,
                actual_mk,
                max_mk,
            } => {
                write!(
                    f,
                    "Sample {sample_index} temperature {actual_mk} mK exceeds max {max_mk} mK"
                )
            }
            Self::LatencySloExceeded {
                elapsed_ns,
                limit_ns,
            } => {
                write!(
                    f,
                    "Latency SLO {elapsed_ns} ns exceeded budget {limit_ns} ns"
                )
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "Master beacon node and target consumer cannot be identical"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::NonZeroReservedBytes => write!(f, "Reserved bytes must be all zero"),
        }
    }
}

impl std::error::Error for JosephsonQuantumBeaconError {}

impl JosephsonQuantumBeaconDescriptor {
    /// Derives the 32-byte MAC key using BLAKE3 derive_key with endpoints and domain context.
    pub fn derive_mac_key(master_node: &[u8; 32], target_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(master_node);
        key_material[32..64].copy_from_slice(target_node);
        blake3_derive_key(DOMAIN_JOSEPHSON_QUANTUM_BEACON_STR, &key_material)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(
            &self.master_cryogenic_beacon_node_hgei,
            &self.target_entropy_consumer_node_hgei,
        );
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies that the embedded MAC matches the computed keyed hash.
    pub fn verify_mac(&self) -> Result<(), JosephsonQuantumBeaconError> {
        let expected = self.compute_mac();
        if self.mac == expected {
            Ok(())
        } else {
            Err(JosephsonQuantumBeaconError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; JOSEPHSON_QUANTUM_BEACON_WIRE_LEN] {
        let mut buf = [0u8; JOSEPHSON_QUANTUM_BEACON_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.beacon_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.beacon_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.entropy_samples.to_be_bytes());
        buf[16..20].copy_from_slice(&self.josephson_freq_ghz.to_be_bytes());
        buf[20..24].copy_from_slice(&self.critical_current_na.to_be_bytes());
        buf[24..28].copy_from_slice(&self.min_entropy_permille.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.master_cryogenic_beacon_node_hgei);
        buf[68..100].copy_from_slice(&self.target_entropy_consumer_node_hgei);
        buf[100..132].copy_from_slice(&self.tunneling_entropy_merkle_root);
        buf[132..164].copy_from_slice(&self.microwave_synthesis_digest);
        buf[164..196].copy_from_slice(&self.latched_post_beacon_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(
        bytes: &[u8; JOSEPHSON_QUANTUM_BEACON_WIRE_LEN],
    ) -> Result<Self, JosephsonQuantumBeaconError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != JOSEPHSON_QUANTUM_BEACON_MAGIC {
            return Err(JosephsonQuantumBeaconError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != JOSEPHSON_QUANTUM_BEACON_VERSION {
            return Err(JosephsonQuantumBeaconError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_JOSEPHSON_BEACON_STAGES) != FLAG_ALL_JOSEPHSON_BEACON_STAGES {
            return Err(JosephsonQuantumBeaconError::IncompleteFlags(flags));
        }

        let beacon_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION..=PROFILE_TOPOLOGICAL_MAJORANA_JOSEPHSON)
            .contains(&beacon_profile)
        {
            return Err(JosephsonQuantumBeaconError::InvalidBeaconProfile(
                beacon_profile,
            ));
        }

        let beacon_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let entropy_samples = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_QUANTUM_ENTROPY_SAMPLES..=MAX_QUANTUM_ENTROPY_SAMPLES).contains(&entropy_samples) {
            return Err(JosephsonQuantumBeaconError::InvalidEntropySampleCount {
                count: entropy_samples as usize,
                min: MIN_QUANTUM_ENTROPY_SAMPLES,
                max: MAX_QUANTUM_ENTROPY_SAMPLES,
            });
        }

        let josephson_freq_ghz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_JOSEPHSON_FREQ_GHZ..=MAX_JOSEPHSON_FREQ_GHZ).contains(&josephson_freq_ghz) {
            return Err(JosephsonQuantumBeaconError::JosephsonFrequencyOutOfRange {
                actual_ghz: josephson_freq_ghz,
                min_ghz: MIN_JOSEPHSON_FREQ_GHZ,
                max_ghz: MAX_JOSEPHSON_FREQ_GHZ,
            });
        }

        let critical_current_na = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CRITICAL_CURRENT_NA..=MAX_CRITICAL_CURRENT_NA).contains(&critical_current_na) {
            return Err(JosephsonQuantumBeaconError::CriticalCurrentOutOfRange {
                actual_na: critical_current_na,
                min_na: MIN_CRITICAL_CURRENT_NA,
                max_na: MAX_CRITICAL_CURRENT_NA,
            });
        }

        let min_entropy_permille = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_ENTROPY_PERMILLE..=MAX_ENTROPY_PERMILLE).contains(&min_entropy_permille) {
            return Err(JosephsonQuantumBeaconError::MinEntropyThresholdViolated {
                actual_permille: min_entropy_permille,
                min_permille: MIN_ENTROPY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_JOSEPHSON_BEACON_LATENCY_NS {
            return Err(JosephsonQuantumBeaconError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                limit_ns: MAX_JOSEPHSON_BEACON_LATENCY_NS,
            });
        }

        let mut master_cryogenic_beacon_node_hgei = [0u8; 32];
        master_cryogenic_beacon_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut target_entropy_consumer_node_hgei = [0u8; 32];
        target_entropy_consumer_node_hgei.copy_from_slice(&bytes[68..100]);

        if master_cryogenic_beacon_node_hgei == target_entropy_consumer_node_hgei {
            return Err(JosephsonQuantumBeaconError::IdenticalEndpoints);
        }

        let mut tunneling_entropy_merkle_root = [0u8; 32];
        tunneling_entropy_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut microwave_synthesis_digest = [0u8; 32];
        microwave_synthesis_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_beacon_state_root = [0u8; 32];
        latched_post_beacon_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(JosephsonQuantumBeaconError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            beacon_profile,
            beacon_epoch,
            entropy_samples,
            josephson_freq_ghz,
            critical_current_na,
            min_entropy_permille,
            execution_latency_ns,
            master_cryogenic_beacon_node_hgei,
            target_entropy_consumer_node_hgei,
            tunneling_entropy_merkle_root,
            microwave_synthesis_digest,
            latched_post_beacon_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine implementing the 3-step lifecycle for Stage 137 Josephson Quantum Randomness & Entanglement Beacon.
#[derive(Debug, Clone)]
pub struct JosephsonQuantumBeaconEngine {
    beacon_epoch: u32,
    latched_state_root: [u8; 32],
    step1_root: Option<[u8; 32]>,
    step1_samples: Option<u32>,
    step1_profile: Option<u16>,
    step2_digest: Option<[u8; 32]>,
    step2_freq: Option<u32>,
    step2_current: Option<u32>,
    step2_min_entropy: Option<u32>,
    start_time: Option<Instant>,
}

impl JosephsonQuantumBeaconEngine {
    /// Creates a new engine instance initialized at specified base epoch.
    pub fn new(initial_epoch: u32) -> Self {
        let mut init_buf = Vec::with_capacity(40);
        init_buf.extend_from_slice(DOMAIN_JOSEPHSON_QUANTUM_BEACON);
        init_buf.extend_from_slice(&initial_epoch.to_be_bytes());
        let initial_root = blake3_hash(&init_buf);
        Self {
            beacon_epoch: initial_epoch,
            latched_state_root: initial_root,
            step1_root: None,
            step1_samples: None,
            step1_profile: None,
            step2_digest: None,
            step2_freq: None,
            step2_current: None,
            step2_min_entropy: None,
            start_time: None,
        }
    }

    /// Step 1: Sample macroscopic quantum tunneling and verify cryogenic junction thermal limits.
    pub fn execute_step1_sample_tunneling(
        &mut self,
        beacon_profile: u16,
        samples: &[JosephsonTunnelingSampleRecord],
    ) -> Result<[u8; 32], JosephsonQuantumBeaconError> {
        self.start_time = Some(Instant::now());

        if !(PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION..=PROFILE_TOPOLOGICAL_MAJORANA_JOSEPHSON)
            .contains(&beacon_profile)
        {
            return Err(JosephsonQuantumBeaconError::InvalidBeaconProfile(
                beacon_profile,
            ));
        }

        let n = samples.len();
        if !(MIN_QUANTUM_ENTROPY_SAMPLES as usize..=MAX_QUANTUM_ENTROPY_SAMPLES as usize)
            .contains(&n)
        {
            return Err(JosephsonQuantumBeaconError::InvalidEntropySampleCount {
                count: n,
                min: MIN_QUANTUM_ENTROPY_SAMPLES,
                max: MAX_QUANTUM_ENTROPY_SAMPLES,
            });
        }

        for record in samples {
            if record.junction_temp_mk > MAX_CRYOGENIC_TEMP_MK {
                return Err(JosephsonQuantumBeaconError::CryogenicTemperatureExceeded {
                    sample_index: record.sample_index,
                    actual_mk: record.junction_temp_mk,
                    max_mk: MAX_CRYOGENIC_TEMP_MK,
                });
            }
        }

        // Pairwise Merkle leaf hash construction
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(n);
        for record in samples {
            let mut leaf_buf = Vec::with_capacity(80);
            leaf_buf.extend_from_slice(DOMAIN_JOSEPHSON_QUANTUM_BEACON);
            leaf_buf.extend_from_slice(&record.sample_index.to_be_bytes());
            leaf_buf.extend_from_slice(&record.tunneling_voltage_nv.to_be_bytes());
            leaf_buf.extend_from_slice(&record.junction_phase_cdeg.to_be_bytes());
            leaf_buf.extend_from_slice(&record.microwave_power_dbm.to_be_bytes());
            leaf_buf.extend_from_slice(&record.junction_temp_mk.to_be_bytes());
            leaf_buf.extend_from_slice(&record.sample_digest);
            leaf_hashes.push(blake3_hash(&leaf_buf));
        }

        while leaf_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(leaf_hashes.len().div_ceil(2));
            for chunk in leaf_hashes.chunks(2) {
                if chunk.len() == 2 {
                    let mut pair = [0u8; 64];
                    pair[0..32].copy_from_slice(&chunk[0]);
                    pair[32..64].copy_from_slice(&chunk[1]);
                    next_level.push(blake3_hash(&pair));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            leaf_hashes = next_level;
        }

        let root = leaf_hashes.first().copied().unwrap_or([0u8; 32]);

        self.step1_root = Some(root);
        self.step1_samples = Some(n as u32);
        self.step1_profile = Some(beacon_profile);

        Ok(root)
    }

    /// Step 2: Synthesize Josephson microwave frequency and verify quantum min-entropy bounds.
    pub fn execute_step2_synthesize_microwave_beacon(
        &mut self,
        witnesses: &[EntanglementBeaconWitnessEntry],
        josephson_freq_ghz: u32,
        critical_current_na: u32,
        min_entropy_permille: u32,
    ) -> Result<[u8; 32], JosephsonQuantumBeaconError> {
        if self.step1_root.is_none() {
            return Err(JosephsonQuantumBeaconError::IncompleteFlags(0));
        }

        if !(MIN_JOSEPHSON_FREQ_GHZ..=MAX_JOSEPHSON_FREQ_GHZ).contains(&josephson_freq_ghz) {
            return Err(JosephsonQuantumBeaconError::JosephsonFrequencyOutOfRange {
                actual_ghz: josephson_freq_ghz,
                min_ghz: MIN_JOSEPHSON_FREQ_GHZ,
                max_ghz: MAX_JOSEPHSON_FREQ_GHZ,
            });
        }

        if !(MIN_CRITICAL_CURRENT_NA..=MAX_CRITICAL_CURRENT_NA).contains(&critical_current_na) {
            return Err(JosephsonQuantumBeaconError::CriticalCurrentOutOfRange {
                actual_na: critical_current_na,
                min_na: MIN_CRITICAL_CURRENT_NA,
                max_na: MAX_CRITICAL_CURRENT_NA,
            });
        }

        if !(MIN_ENTROPY_PERMILLE..=MAX_ENTROPY_PERMILLE).contains(&min_entropy_permille) {
            return Err(JosephsonQuantumBeaconError::MinEntropyThresholdViolated {
                actual_permille: min_entropy_permille,
                min_permille: MIN_ENTROPY_PERMILLE,
            });
        }

        let mut digest_buf = Vec::with_capacity(witnesses.len() * 44 + 48);
        digest_buf.extend_from_slice(DOMAIN_JOSEPHSON_QUANTUM_BEACON);
        digest_buf.extend_from_slice(&josephson_freq_ghz.to_be_bytes());
        digest_buf.extend_from_slice(&critical_current_na.to_be_bytes());
        digest_buf.extend_from_slice(&min_entropy_permille.to_be_bytes());
        for entry in witnesses {
            digest_buf.extend_from_slice(&entry.witness_index.to_be_bytes());
            digest_buf.extend_from_slice(&entry.flux_bias_flux_quantum_permille.to_be_bytes());
            digest_buf.extend_from_slice(&entry.shapiro_step_order.to_be_bytes());
            digest_buf.extend_from_slice(&entry.phase_locking_jitter_fs.to_be_bytes());
            digest_buf.extend_from_slice(&entry.witness_digest);
        }

        let digest = blake3_hash(&digest_buf);
        self.step2_digest = Some(digest);
        self.step2_freq = Some(josephson_freq_ghz);
        self.step2_current = Some(critical_current_na);
        self.step2_min_entropy = Some(min_entropy_permille);

        Ok(digest)
    }

    /// Step 3: Latch post-beacon state root and advance epoch monotonicity.
    pub fn execute_step3_latch_beacon_state(
        &mut self,
        next_epoch: u32,
        master_node: &[u8; 32],
        target_node: &[u8; 32],
    ) -> Result<
        (
            JosephsonQuantumBeaconDescriptor,
            [u8; JOSEPHSON_QUANTUM_BEACON_WIRE_LEN],
        ),
        JosephsonQuantumBeaconError,
    > {
        let root = self
            .step1_root
            .ok_or(JosephsonQuantumBeaconError::IncompleteFlags(0))?;
        let samples = self.step1_samples.unwrap_or(MIN_QUANTUM_ENTROPY_SAMPLES);
        let profile = self
            .step1_profile
            .unwrap_or(PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION);
        let digest = self
            .step2_digest
            .ok_or(JosephsonQuantumBeaconError::IncompleteFlags(
                FLAG_MACROSCOPIC_TUNNELING_SAMPLED,
            ))?;
        let freq = self.step2_freq.unwrap_or(24);
        let current = self.step2_current.unwrap_or(1_500);
        let min_entropy = self.step2_min_entropy.unwrap_or(985);

        if next_epoch <= self.beacon_epoch {
            return Err(JosephsonQuantumBeaconError::NonMonotonicBeaconEpoch {
                current: self.beacon_epoch,
                proposed: next_epoch,
            });
        }

        if master_node == target_node {
            return Err(JosephsonQuantumBeaconError::IdenticalEndpoints);
        }

        let elapsed_ns = self
            .start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(1_000);

        if elapsed_ns > MAX_JOSEPHSON_BEACON_LATENCY_NS {
            return Err(JosephsonQuantumBeaconError::LatencySloExceeded {
                elapsed_ns,
                limit_ns: MAX_JOSEPHSON_BEACON_LATENCY_NS,
            });
        }

        let mut state_buf = [0u8; 192];
        state_buf[0..32].copy_from_slice(&self.latched_state_root);
        state_buf[32..64].copy_from_slice(&root);
        state_buf[64..96].copy_from_slice(&digest);
        state_buf[96..128].copy_from_slice(master_node);
        state_buf[128..160].copy_from_slice(target_node);
        state_buf[160..164].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[164..166].copy_from_slice(&profile.to_be_bytes());
        state_buf[166..170].copy_from_slice(&freq.to_be_bytes());
        state_buf[170..174].copy_from_slice(&current.to_be_bytes());
        state_buf[174..178].copy_from_slice(&min_entropy.to_be_bytes());
        let new_state_root = blake3_hash(&state_buf);

        let mut desc = JosephsonQuantumBeaconDescriptor {
            magic: JOSEPHSON_QUANTUM_BEACON_MAGIC,
            version: JOSEPHSON_QUANTUM_BEACON_VERSION,
            flags: FLAG_ALL_JOSEPHSON_BEACON_STAGES,
            beacon_profile: profile,
            beacon_epoch: next_epoch,
            entropy_samples: samples,
            josephson_freq_ghz: freq,
            critical_current_na: current,
            min_entropy_permille: min_entropy,
            execution_latency_ns: elapsed_ns,
            master_cryogenic_beacon_node_hgei: *master_node,
            target_entropy_consumer_node_hgei: *target_node,
            tunneling_entropy_merkle_root: root,
            microwave_synthesis_digest: digest,
            latched_post_beacon_state_root: new_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();
        let wire = desc.to_wire_bytes();

        self.beacon_epoch = next_epoch;
        self.latched_state_root = new_state_root;

        Ok((desc, wire))
    }

    /// Convenience runner executing the full 3-step lifecycle in one call.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_josephson_quantum_beacon(
        &mut self,
        beacon_profile: u16,
        samples: &[JosephsonTunnelingSampleRecord],
        witnesses: &[EntanglementBeaconWitnessEntry],
        josephson_freq_ghz: u32,
        critical_current_na: u32,
        min_entropy_permille: u32,
        next_epoch: u32,
        master_node: &[u8; 32],
        target_node: &[u8; 32],
    ) -> Result<
        (
            JosephsonQuantumBeaconDescriptor,
            [u8; JOSEPHSON_QUANTUM_BEACON_WIRE_LEN],
        ),
        JosephsonQuantumBeaconError,
    > {
        self.execute_step1_sample_tunneling(beacon_profile, samples)?;
        self.execute_step2_synthesize_microwave_beacon(
            witnesses,
            josephson_freq_ghz,
            critical_current_na,
            min_entropy_permille,
        )?;
        self.execute_step3_latch_beacon_state(next_epoch, master_node, target_node)
    }

    /// Accessor for current beacon epoch.
    pub fn current_epoch(&self) -> u32 {
        self.beacon_epoch
    }

    /// Accessor for latched beacon state root.
    pub fn latched_state_root(&self) -> [u8; 32] {
        self.latched_state_root
    }
}

/// Helper function to create a test node HGEI.
pub fn make_test_beacon_node(id: u8) -> [u8; 32] {
    let mut hgei = [0u8; 32];
    hgei[0] = id;
    hgei[31] = 0xBE; // Beacon marker
    let node = HgeiV3(hgei);
    *node.as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_mock_samples(count: usize, temp_mk: u32) -> Vec<JosephsonTunnelingSampleRecord> {
        (0..count)
            .map(|i| {
                let mut digest_buf = [0u8; 36];
                digest_buf[0..4].copy_from_slice(&(i as u32).to_be_bytes());
                digest_buf[4..36].fill(0x37);
                JosephsonTunnelingSampleRecord {
                    sample_index: i as u32,
                    tunneling_voltage_nv: 12_500 + (i as i32 % 100),
                    junction_phase_cdeg: ((i as i16) * 15) % 18000,
                    microwave_power_dbm: -45,
                    junction_temp_mk: temp_mk,
                    sample_digest: blake3_hash(&digest_buf),
                }
            })
            .collect()
    }

    fn generate_mock_witnesses(count: usize) -> Vec<EntanglementBeaconWitnessEntry> {
        (0..count)
            .map(|i| {
                let mut digest_buf = [0u8; 36];
                digest_buf[0..4].copy_from_slice(&(i as u32).to_be_bytes());
                digest_buf[4..36].fill(0x5A);
                EntanglementBeaconWitnessEntry {
                    witness_index: i as u32,
                    flux_bias_flux_quantum_permille: 500,
                    shapiro_step_order: 1,
                    phase_locking_jitter_fs: 45_000,
                    witness_digest: blake3_hash(&digest_buf),
                }
            })
            .collect()
    }

    #[test]
    fn test_stage137_josephson_quantum_beacon_lifecycle_and_wire_roundtrip() {
        let mut engine = JosephsonQuantumBeaconEngine::new(10);
        let master = make_test_beacon_node(0x10);
        let consumer = make_test_beacon_node(0x20);

        let samples = generate_mock_samples(64, 15); // 15 mK dilution fridge
        let witnesses = generate_mock_witnesses(4);

        let (desc, wire) = engine
            .execute_full_josephson_quantum_beacon(
                PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
                &samples,
                &witnesses,
                24,    // 24 GHz microwave synthesis
                2_500, // 2.5 µA critical current
                995,   // 99.5% min-entropy
                11,
                &master,
                &consumer,
            )
            .expect("Josephson quantum beacon lifecycle should succeed");

        assert_eq!(desc.magic, JOSEPHSON_QUANTUM_BEACON_MAGIC);
        assert_eq!(desc.version, JOSEPHSON_QUANTUM_BEACON_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_JOSEPHSON_BEACON_STAGES);
        assert_eq!(desc.beacon_epoch, 11);
        assert_eq!(desc.entropy_samples, 64);
        assert_eq!(desc.josephson_freq_ghz, 24);
        assert_eq!(desc.critical_current_na, 2_500);
        assert_eq!(desc.min_entropy_permille, 995);
        assert_eq!(desc.master_cryogenic_beacon_node_hgei, master);
        assert_eq!(desc.target_entropy_consumer_node_hgei, consumer);
        assert!(desc.verify_mac().is_ok());

        // Wire roundtrip
        let decoded = JosephsonQuantumBeaconDescriptor::from_wire_bytes(&wire)
            .expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage137_josephson_quantum_beacon_parameter_bounds_and_cryogenic_limits() {
        let mut engine = JosephsonQuantumBeaconEngine::new(1);
        let master = make_test_beacon_node(0x01);
        let consumer = make_test_beacon_node(0x02);

        // 1. Invalid sample count (< 64)
        let too_few_samples = generate_mock_samples(32, 20);
        let witnesses = generate_mock_witnesses(2);
        let err = engine.execute_full_josephson_quantum_beacon(
            PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
            &too_few_samples,
            &witnesses,
            10,
            1_000,
            960,
            2,
            &master,
            &consumer,
        );
        assert!(matches!(
            err,
            Err(JosephsonQuantumBeaconError::InvalidEntropySampleCount { .. })
        ));

        // 2. Cryogenic temperature exceeded (> 4,200 mK)
        let hot_samples = generate_mock_samples(64, 4_500);
        let err = engine
            .execute_step1_sample_tunneling(PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION, &hot_samples);
        assert!(matches!(
            err,
            Err(JosephsonQuantumBeaconError::CryogenicTemperatureExceeded { .. })
        ));

        // 3. Min-entropy below threshold (< 950‰)
        let valid_samples = generate_mock_samples(64, 50);
        engine
            .execute_step1_sample_tunneling(PROFILE_SNS_PROXIMITY_MICROBRIDGE, &valid_samples)
            .unwrap();
        let err = engine.execute_step2_synthesize_microwave_beacon(
            &witnesses, 10, 1_000, 940, // Below 950‰
        );
        assert!(matches!(
            err,
            Err(JosephsonQuantumBeaconError::MinEntropyThresholdViolated { .. })
        ));

        // 4. Identical endpoints rejection
        engine
            .execute_step2_synthesize_microwave_beacon(&witnesses, 10, 1_000, 980)
            .unwrap();
        let err = engine.execute_step3_latch_beacon_state(2, &master, &master);
        assert!(matches!(
            err,
            Err(JosephsonQuantumBeaconError::IdenticalEndpoints)
        ));

        // 5. Non-monotonic epoch rejection
        let err = engine.execute_step3_latch_beacon_state(1, &master, &consumer);
        assert!(matches!(
            err,
            Err(JosephsonQuantumBeaconError::NonMonotonicBeaconEpoch { .. })
        ));
    }

    #[test]
    fn test_stage137_josephson_quantum_beacon_tamper_matrix() {
        let mut engine = JosephsonQuantumBeaconEngine::new(5);
        let master = make_test_beacon_node(0x05);
        let consumer = make_test_beacon_node(0x06);
        let samples = generate_mock_samples(64, 25);
        let witnesses = generate_mock_witnesses(2);

        let (_, wire) = engine
            .execute_full_josephson_quantum_beacon(
                PROFILE_SQUID_FLUX_ENTANGLEMENT_ARRAY,
                &samples,
                &witnesses,
                15,
                3_000,
                990,
                6,
                &master,
                &consumer,
            )
            .unwrap();

        // 16-point tamper matrix across critical byte offsets
        let tamper_offsets = [
            0, 1, 2, 3, // Magic bytes
            4, // Version byte
            5, // Flags byte
            6, 7, // Profile
            8, 11, // Epoch
            12, 15, // Samples count
            16, 19, // Frequency
            20, 23, // Critical current
            24, 27, // Min-entropy
            36, 67, // Master node HGEI
            68, 99, // Target consumer HGEI
            100, 131, // Merkle root
            132, 163, // Synthesis digest
            164, 195, // State root
            196, 207, // Reserved
            208, 239, // MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let res = JosephsonQuantumBeaconDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tampering at wire offset {offset} must be rejected"
            );
        }
    }
}
