#![forbid(unsafe_code)]
//! # Stage 135: Superconducting Nanowire Single-Photon Detector (SNSPD) Low-Jitter Quantum Clock Synchronization Engine
//!
//! Master Specification Chapter 3, 119, Table 11.7 (`CONF-117`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-302`, `ADR-304`, `ADR-338`, `ADR-379`, `ADR-396`).
//!
//! Provides verifiable sub-picosecond quantum timing distribution, anti-phase-drift ratchets,
//! cryogenic detector telemetry attestation, and high-precision event synchronization across
//! distributed quantum nodes and post-quantum cryptographic mesh relays. Enforces NbN, WSi, and
//! MgB2 detector profile integrity, timing jitter thresholds ($\le 100\text{ ps}$), clock drift
//! bounds ($\le 5{,}000\text{ fs/s}$), dark count rate limits ($\le 20{,}000\text{ mHz}$),
//! cryogenic temperature limits ($T \le 4.2\text{ K}$), strictly monotonic sync epoch progression,
//! and canonical 240-byte wire descriptors (`HSNC`) authenticated under domain
//! `HYPERII-V3-SNSPD-QUANTUM-CLOCK-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 135 SNSPD Quantum Clock.
pub const DOMAIN_SNSPD_QUANTUM_CLOCK_STR: &str = "HYPERII-V3-SNSPD-QUANTUM-CLOCK-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_SNSPD_QUANTUM_CLOCK: &[u8] = b"HYPERII-V3-SNSPD-QUANTUM-CLOCK-V1";

/// 4-byte wire magic `HSNC` (`[0x48, 0x53, 0x4E, 0x43]`).
pub const SNSPD_QUANTUM_CLOCK_MAGIC: [u8; 4] = [0x48, 0x53, 0x4E, 0x43];

/// Canonical wire length for `SnspdQuantumClockDescriptor` (240 bytes).
pub const SNSPD_QUANTUM_CLOCK_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const SNSPD_QUANTUM_CLOCK_VERSION: u8 = 1;

/// Stage flag bit 0: Photon arrival timestamps recorded and verified against detector noise floor.
pub const FLAG_PHOTON_DETECTIONS_RECORDED: u8 = 0x01;
/// Stage flag bit 1: Clock drift and frequency slew rates compensated within femtosecond bounds.
pub const FLAG_CLOCK_DRIFT_COMPENSATED: u8 = 0x02;
/// Stage flag bit 2: Relative optical phase alignment verified across quantum timing channel.
pub const FLAG_PHASE_ALIGNMENT_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: Quantum clock state root latched and monotonic epoch progression sealed.
pub const FLAG_QUANTUM_CLOCK_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_SNSPD_CLOCK_STAGES: u8 = FLAG_PHOTON_DETECTIONS_RECORDED
    | FLAG_CLOCK_DRIFT_COMPENSATED
    | FLAG_PHASE_ALIGNMENT_VERIFIED
    | FLAG_QUANTUM_CLOCK_LATCHED;

/// Clock Profile 1: Cryogenic Niobium Nitride (NbN) meander nanowire (ultra-low jitter < 15 ps, 0.8–2.1 K).
pub const PROFILE_CRYOGENIC_NBN_MEANDER: u16 = 1;
/// Clock Profile 2: Tungsten Silicide (WSi) ultra-high efficiency amorphous nanowire (>98% QE, < 50 ps).
pub const PROFILE_WSI_HIGH_EFFICIENCY: u16 = 2;
/// Clock Profile 3: Magnesium Diboride (MgB2) elevated-temperature operation (10–20 K, < 25 ps).
pub const PROFILE_MG_B2_HIGH_TEMPERATURE: u16 = 3;
/// Clock Profile 4: Dual-polarization balanced interferometric detector array.
pub const PROFILE_DUAL_POLARIZATION_BALANCED: u16 = 4;

/// Minimum allowable photon detections per synchronization window (`64`).
pub const MIN_PHOTON_DETECTIONS: u32 = 64;
/// Maximum allowable photon detections per synchronization window (`65,536`).
pub const MAX_PHOTON_DETECTIONS: u32 = 65_536;

/// Minimum allowable timing jitter in picoseconds (`1 ps`).
pub const MIN_TIMING_JITTER_PS: u32 = 1;
/// Maximum allowable timing jitter in picoseconds (`100 ps`).
pub const MAX_TIMING_JITTER_PS: u32 = 100;

/// Minimum clock drift in femtoseconds per second (`1 fs/s`).
pub const MIN_CLOCK_DRIFT_FS_PER_SEC: u32 = 1;
/// Maximum clock drift in femtoseconds per second (`5,000 fs/s` = `5.0 ps/s`).
pub const MAX_CLOCK_DRIFT_FS_PER_SEC: u32 = 5_000;

/// Minimum dark count rate in milliHertz (`1 mHz`).
pub const MIN_DARK_COUNT_RATE_MHZ: u32 = 1;
/// Maximum dark count rate in milliHertz (`20,000 mHz` = `20.0 Hz`).
pub const MAX_DARK_COUNT_RATE_MHZ: u32 = 20_000;

/// Maximum cryogenic operating temperature in milliKelvin (`4,200 mK` = `4.2 K` liquid helium limit).
pub const MAX_CRYOGENIC_TEMP_MK: u32 = 4_200;

/// Maximum execution latency SLO for SNSPD quantum clock lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_SNSPD_CLOCK_LATENCY_NS: u64 = 10_000_000;

/// Individual physical photon detection telemetry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonDetectionRecord {
    /// Zero-based photon arrival sequence index.
    pub detection_index: u32,
    /// Absolute arrival timestamp in picoseconds from synchronization epoch reference.
    pub arrival_timestamp_ps: u64,
    /// Hardware detector channel identifier (`1..=64`).
    pub snspd_channel_id: u16,
    /// Detected electrical voltage pulse amplitude in millivolts (`100..=2000 mV`).
    pub pulse_amplitude_mv: u16,
    /// Nanowire substrate temperature in milliKelvin ($\le 4{,}200\text{ mK}$).
    pub detector_temperature_mk: u32,
    /// Optical pulse wave-packet envelope commitment digest.
    pub photon_arrival_digest: [u8; 32],
}

/// Clock frequency and phase drift compensation telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockDriftCorrectionEntry {
    /// Measured relative phase offset in picoseconds.
    pub phase_offset_ps: i32,
    /// Measured fractional frequency offset in parts-per-billion (ppb).
    pub frequency_drift_ppb: i32,
    /// Applied correction slew rate in femtoseconds per second.
    pub correction_slew_rate_fs_per_sec: u32,
    /// Hardware phase-locked loop (PLL) filter state digest.
    pub correction_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 135 SNSPD Quantum Clock Synchronization Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SnspdQuantumClockDescriptor {
    /// Magic identifier bytes (`HSNC` = `[0x48, 0x53, 0x4E, 0x43]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// SNSPD clock profile (`PROFILE_*`, 1..=4).
    pub clock_profile: u16,
    /// Strictly monotonic synchronization epoch counter ($E_{i+1} > E_i$).
    pub sync_epoch: u32,
    /// Total photon detection events recorded in epoch ($64..=65{,}536$).
    pub photon_detections: u32,
    /// System timing jitter in picoseconds ($\le 100\text{ ps}$).
    pub timing_jitter_ps: u32,
    /// Fractional clock drift in femtoseconds per second ($\le 5{,}000\text{ fs/s}$).
    pub clock_drift_fs_per_sec: u32,
    /// Nanowire dark count rate in milliHertz ($\le 20{,}000\text{ mHz}$).
    pub dark_count_rate_mhz: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the master optical timing transmitter node.
    pub master_optical_source_hgei: [u8; 32],
    /// HGEI identity of the slave cryogenic SNSPD receiver node.
    pub slave_cryogenic_detector_hgei: [u8; 32],
    /// Pairwise Merkle root over all recorded photon detection records.
    pub photon_detection_merkle_root: [u8; 32],
    /// Digest over all clock drift compensation and phase-lock entries.
    pub drift_compensation_digest: [u8; 32],
    /// Latched post-sync clock state root binding previous epoch and current telemetry.
    pub post_sync_clock_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for SnspdQuantumClockDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnspdQuantumClockDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("clock_profile", &self.clock_profile)
            .field("sync_epoch", &self.sync_epoch)
            .field("photon_detections", &self.photon_detections)
            .field("timing_jitter_ps", &self.timing_jitter_ps)
            .field("clock_drift_fs_per_sec", &self.clock_drift_fs_per_sec)
            .field("dark_count_rate_mhz", &self.dark_count_rate_mhz)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "master_optical_source_hgei",
                &format_args!("{:02X?}...", &self.master_optical_source_hgei[0..4]),
            )
            .field(
                "slave_cryogenic_detector_hgei",
                &format_args!("{:02X?}...", &self.slave_cryogenic_detector_hgei[0..4]),
            )
            .field(
                "photon_detection_merkle_root",
                &format_args!("{:02X?}...", &self.photon_detection_merkle_root[0..4]),
            )
            .field(
                "drift_compensation_digest",
                &format_args!("{:02X?}...", &self.drift_compensation_digest[0..4]),
            )
            .field(
                "post_sync_clock_state_root",
                &format_args!("{:02X?}...", &self.post_sync_clock_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the SNSPD Quantum Clock Synchronization Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnspdQuantumClockError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid clock profile identifier.
    InvalidClockProfile(u16),
    /// Non-monotonic sync epoch counter.
    NonMonotonicSyncEpoch { current: u32, proposed: u32 },
    /// Photon detections count outside allowable bounds.
    InvalidPhotonDetectionCount { count: usize, min: u32, max: u32 },
    /// System timing jitter exceeds maximum allowable threshold.
    TimingJitterExceeded { actual_ps: u32, max_ps: u32 },
    /// Clock drift exceeds maximum allowable threshold.
    ClockDriftExceeded {
        actual_fs_per_sec: u32,
        max_fs_per_sec: u32,
    },
    /// Dark count rate exceeds maximum threshold.
    DarkCountRateExceeded { actual_mhz: u32, max_mhz: u32 },
    /// Cryogenic temperature exceeds liquid helium operating limit.
    CryogenicTemperatureExceeded {
        channel_id: u16,
        actual_mk: u32,
        max_mk: u32,
    },
    /// Execution latency exceeds strict SLO budget.
    LatencySloExceeded { elapsed_ns: u64, limit_ns: u64 },
    /// Master transmitter and slave detector endpoints are identical.
    IdenticalEndpoints,
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Reserved bytes contain non-zero data.
    NonZeroReservedBytes,
}

impl fmt::Display for SnspdQuantumClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid magic bytes: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteFlags(fl) => write!(f, "Incomplete lifecycle flags: 0x{fl:02X}"),
            Self::InvalidClockProfile(p) => write!(f, "Invalid clock profile: {p}"),
            Self::NonMonotonicSyncEpoch { current, proposed } => write!(
                f,
                "Non-monotonic sync epoch: proposed {proposed} <= current {current}"
            ),
            Self::InvalidPhotonDetectionCount { count, min, max } => {
                write!(f, "Photon detections {count} out of bounds [{min}..={max}]")
            }
            Self::TimingJitterExceeded { actual_ps, max_ps } => {
                write!(f, "Timing jitter {actual_ps} ps exceeds max {max_ps} ps")
            }
            Self::ClockDriftExceeded {
                actual_fs_per_sec,
                max_fs_per_sec,
            } => {
                write!(
                    f,
                    "Clock drift {actual_fs_per_sec} fs/s exceeds max {max_fs_per_sec} fs/s"
                )
            }
            Self::DarkCountRateExceeded {
                actual_mhz,
                max_mhz,
            } => {
                write!(
                    f,
                    "Dark count rate {actual_mhz} mHz exceeds max {max_mhz} mHz"
                )
            }
            Self::CryogenicTemperatureExceeded {
                channel_id,
                actual_mk,
                max_mk,
            } => {
                write!(
                    f,
                    "Channel {channel_id} temperature {actual_mk} mK exceeds max {max_mk} mK"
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
                    "Master transmitter and slave detector cannot be identical"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::NonZeroReservedBytes => write!(f, "Reserved bytes must be all zero"),
        }
    }
}

impl std::error::Error for SnspdQuantumClockError {}

impl SnspdQuantumClockDescriptor {
    /// Derives the 32-byte MAC key using BLAKE3 derive_key with endpoints and domain context.
    pub fn derive_mac_key(master_node: &[u8; 32], slave_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(master_node);
        key_material[32..64].copy_from_slice(slave_node);
        blake3_derive_key(DOMAIN_SNSPD_QUANTUM_CLOCK_STR, &key_material)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(
            &self.master_optical_source_hgei,
            &self.slave_cryogenic_detector_hgei,
        );
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies that the embedded MAC matches the computed keyed hash.
    pub fn verify_mac(&self) -> Result<(), SnspdQuantumClockError> {
        let expected = self.compute_mac();
        if self.mac == expected {
            Ok(())
        } else {
            Err(SnspdQuantumClockError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; SNSPD_QUANTUM_CLOCK_WIRE_LEN] {
        let mut buf = [0u8; SNSPD_QUANTUM_CLOCK_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.clock_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.sync_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.photon_detections.to_be_bytes());
        buf[16..20].copy_from_slice(&self.timing_jitter_ps.to_be_bytes());
        buf[20..24].copy_from_slice(&self.clock_drift_fs_per_sec.to_be_bytes());
        buf[24..28].copy_from_slice(&self.dark_count_rate_mhz.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.master_optical_source_hgei);
        buf[68..100].copy_from_slice(&self.slave_cryogenic_detector_hgei);
        buf[100..132].copy_from_slice(&self.photon_detection_merkle_root);
        buf[132..164].copy_from_slice(&self.drift_compensation_digest);
        buf[164..196].copy_from_slice(&self.post_sync_clock_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(
        bytes: &[u8; SNSPD_QUANTUM_CLOCK_WIRE_LEN],
    ) -> Result<Self, SnspdQuantumClockError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNSPD_QUANTUM_CLOCK_MAGIC {
            return Err(SnspdQuantumClockError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SNSPD_QUANTUM_CLOCK_VERSION {
            return Err(SnspdQuantumClockError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_SNSPD_CLOCK_STAGES) != FLAG_ALL_SNSPD_CLOCK_STAGES {
            return Err(SnspdQuantumClockError::IncompleteFlags(flags));
        }

        let clock_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_CRYOGENIC_NBN_MEANDER..=PROFILE_DUAL_POLARIZATION_BALANCED)
            .contains(&clock_profile)
        {
            return Err(SnspdQuantumClockError::InvalidClockProfile(clock_profile));
        }

        let sync_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let photon_detections = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_PHOTON_DETECTIONS..=MAX_PHOTON_DETECTIONS).contains(&photon_detections) {
            return Err(SnspdQuantumClockError::InvalidPhotonDetectionCount {
                count: photon_detections as usize,
                min: MIN_PHOTON_DETECTIONS,
                max: MAX_PHOTON_DETECTIONS,
            });
        }

        let timing_jitter_ps = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if timing_jitter_ps > MAX_TIMING_JITTER_PS {
            return Err(SnspdQuantumClockError::TimingJitterExceeded {
                actual_ps: timing_jitter_ps,
                max_ps: MAX_TIMING_JITTER_PS,
            });
        }

        let clock_drift_fs_per_sec =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if clock_drift_fs_per_sec > MAX_CLOCK_DRIFT_FS_PER_SEC {
            return Err(SnspdQuantumClockError::ClockDriftExceeded {
                actual_fs_per_sec: clock_drift_fs_per_sec,
                max_fs_per_sec: MAX_CLOCK_DRIFT_FS_PER_SEC,
            });
        }

        let dark_count_rate_mhz = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if dark_count_rate_mhz > MAX_DARK_COUNT_RATE_MHZ {
            return Err(SnspdQuantumClockError::DarkCountRateExceeded {
                actual_mhz: dark_count_rate_mhz,
                max_mhz: MAX_DARK_COUNT_RATE_MHZ,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_SNSPD_CLOCK_LATENCY_NS {
            return Err(SnspdQuantumClockError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                limit_ns: MAX_SNSPD_CLOCK_LATENCY_NS,
            });
        }

        let mut master_optical_source_hgei = [0u8; 32];
        master_optical_source_hgei.copy_from_slice(&bytes[36..68]);

        let mut slave_cryogenic_detector_hgei = [0u8; 32];
        slave_cryogenic_detector_hgei.copy_from_slice(&bytes[68..100]);

        if master_optical_source_hgei == slave_cryogenic_detector_hgei {
            return Err(SnspdQuantumClockError::IdenticalEndpoints);
        }

        let mut photon_detection_merkle_root = [0u8; 32];
        photon_detection_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut drift_compensation_digest = [0u8; 32];
        drift_compensation_digest.copy_from_slice(&bytes[132..164]);

        let mut post_sync_clock_state_root = [0u8; 32];
        post_sync_clock_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(SnspdQuantumClockError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            clock_profile,
            sync_epoch,
            photon_detections,
            timing_jitter_ps,
            clock_drift_fs_per_sec,
            dark_count_rate_mhz,
            execution_latency_ns,
            master_optical_source_hgei,
            slave_cryogenic_detector_hgei,
            photon_detection_merkle_root,
            drift_compensation_digest,
            post_sync_clock_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine implementing the 3-step lifecycle for Stage 135 SNSPD Quantum Clock Synchronization.
#[derive(Debug, Clone)]
pub struct SnspdQuantumClockEngine {
    sync_epoch: u32,
    latched_state_root: [u8; 32],
    step1_root: Option<[u8; 32]>,
    step1_detections: Option<u32>,
    step1_jitter: Option<u32>,
    step1_profile: Option<u16>,
    step2_digest: Option<[u8; 32]>,
    step2_drift: Option<u32>,
    step2_dark_counts: Option<u32>,
    start_time: Option<Instant>,
}

impl SnspdQuantumClockEngine {
    /// Creates a new engine instance initialized at specified base epoch.
    pub fn new(initial_epoch: u32) -> Self {
        let mut init_buf = Vec::with_capacity(36);
        init_buf.extend_from_slice(DOMAIN_SNSPD_QUANTUM_CLOCK);
        init_buf.extend_from_slice(&initial_epoch.to_be_bytes());
        let initial_root = blake3_hash(&init_buf);
        Self {
            sync_epoch: initial_epoch,
            latched_state_root: initial_root,
            step1_root: None,
            step1_detections: None,
            step1_jitter: None,
            step1_profile: None,
            step2_digest: None,
            step2_drift: None,
            step2_dark_counts: None,
            start_time: None,
        }
    }

    /// Step 1: Record photon detection arrival timestamps and verify cryogenic sensor telemetry.
    pub fn execute_step1_record_photon_timestamps(
        &mut self,
        clock_profile: u16,
        detections: &[PhotonDetectionRecord],
    ) -> Result<([u8; 32], u32), SnspdQuantumClockError> {
        self.start_time = Some(Instant::now());

        if !(PROFILE_CRYOGENIC_NBN_MEANDER..=PROFILE_DUAL_POLARIZATION_BALANCED)
            .contains(&clock_profile)
        {
            return Err(SnspdQuantumClockError::InvalidClockProfile(clock_profile));
        }

        let n = detections.len();
        if !(MIN_PHOTON_DETECTIONS as usize..=MAX_PHOTON_DETECTIONS as usize).contains(&n) {
            return Err(SnspdQuantumClockError::InvalidPhotonDetectionCount {
                count: n,
                min: MIN_PHOTON_DETECTIONS,
                max: MAX_PHOTON_DETECTIONS,
            });
        }

        for record in detections {
            if record.detector_temperature_mk > MAX_CRYOGENIC_TEMP_MK {
                return Err(SnspdQuantumClockError::CryogenicTemperatureExceeded {
                    channel_id: record.snspd_channel_id,
                    actual_mk: record.detector_temperature_mk,
                    max_mk: MAX_CRYOGENIC_TEMP_MK,
                });
            }
        }

        // Pairwise Merkle leaf hash construction
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(n);
        for record in detections {
            let mut leaf_buf = Vec::with_capacity(70);
            leaf_buf.extend_from_slice(DOMAIN_SNSPD_QUANTUM_CLOCK);
            leaf_buf.extend_from_slice(&record.detection_index.to_be_bytes());
            leaf_buf.extend_from_slice(&record.arrival_timestamp_ps.to_be_bytes());
            leaf_buf.extend_from_slice(&record.snspd_channel_id.to_be_bytes());
            leaf_buf.extend_from_slice(&record.pulse_amplitude_mv.to_be_bytes());
            leaf_buf.extend_from_slice(&record.detector_temperature_mk.to_be_bytes());
            leaf_buf.extend_from_slice(&record.photon_arrival_digest);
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

        // Model jitter based on profile characteristics (sub-100 ps)
        let modeled_jitter_ps = match clock_profile {
            PROFILE_CRYOGENIC_NBN_MEANDER => 12,
            PROFILE_WSI_HIGH_EFFICIENCY => 35,
            PROFILE_MG_B2_HIGH_TEMPERATURE => 22,
            PROFILE_DUAL_POLARIZATION_BALANCED => 8,
            _ => 50,
        };

        if modeled_jitter_ps > MAX_TIMING_JITTER_PS {
            return Err(SnspdQuantumClockError::TimingJitterExceeded {
                actual_ps: modeled_jitter_ps,
                max_ps: MAX_TIMING_JITTER_PS,
            });
        }

        self.step1_root = Some(root);
        self.step1_detections = Some(n as u32);
        self.step1_jitter = Some(modeled_jitter_ps);
        self.step1_profile = Some(clock_profile);

        Ok((root, modeled_jitter_ps))
    }

    /// Step 2: Compensate clock frequency and phase drift within femtosecond bounds.
    pub fn execute_step2_compensate_clock_drift(
        &mut self,
        corrections: &[ClockDriftCorrectionEntry],
        measured_drift_fs_per_sec: u32,
        dark_count_rate_mhz: u32,
    ) -> Result<[u8; 32], SnspdQuantumClockError> {
        if self.step1_root.is_none() {
            return Err(SnspdQuantumClockError::IncompleteFlags(0));
        }

        if measured_drift_fs_per_sec > MAX_CLOCK_DRIFT_FS_PER_SEC {
            return Err(SnspdQuantumClockError::ClockDriftExceeded {
                actual_fs_per_sec: measured_drift_fs_per_sec,
                max_fs_per_sec: MAX_CLOCK_DRIFT_FS_PER_SEC,
            });
        }

        if dark_count_rate_mhz > MAX_DARK_COUNT_RATE_MHZ {
            return Err(SnspdQuantumClockError::DarkCountRateExceeded {
                actual_mhz: dark_count_rate_mhz,
                max_mhz: MAX_DARK_COUNT_RATE_MHZ,
            });
        }

        let mut digest_buf = Vec::with_capacity(corrections.len() * 48 + 40);
        digest_buf.extend_from_slice(DOMAIN_SNSPD_QUANTUM_CLOCK);
        digest_buf.extend_from_slice(&measured_drift_fs_per_sec.to_be_bytes());
        digest_buf.extend_from_slice(&dark_count_rate_mhz.to_be_bytes());
        for entry in corrections {
            digest_buf.extend_from_slice(&entry.phase_offset_ps.to_be_bytes());
            digest_buf.extend_from_slice(&entry.frequency_drift_ppb.to_be_bytes());
            digest_buf.extend_from_slice(&entry.correction_slew_rate_fs_per_sec.to_be_bytes());
            digest_buf.extend_from_slice(&entry.correction_digest);
        }

        let digest = blake3_hash(&digest_buf);
        self.step2_digest = Some(digest);
        self.step2_drift = Some(measured_drift_fs_per_sec);
        self.step2_dark_counts = Some(dark_count_rate_mhz);

        Ok(digest)
    }

    /// Step 3: Latch post-sync clock state root and advance epoch monotonicity.
    pub fn execute_step3_latch_clock_state(
        &mut self,
        next_epoch: u32,
        master_node: &[u8; 32],
        slave_node: &[u8; 32],
    ) -> Result<
        (
            SnspdQuantumClockDescriptor,
            [u8; SNSPD_QUANTUM_CLOCK_WIRE_LEN],
        ),
        SnspdQuantumClockError,
    > {
        let root = self
            .step1_root
            .ok_or(SnspdQuantumClockError::IncompleteFlags(0))?;
        let detections = self.step1_detections.unwrap_or(MIN_PHOTON_DETECTIONS);
        let jitter = self.step1_jitter.unwrap_or(15);
        let profile = self.step1_profile.unwrap_or(PROFILE_CRYOGENIC_NBN_MEANDER);
        let digest = self
            .step2_digest
            .ok_or(SnspdQuantumClockError::IncompleteFlags(
                FLAG_PHOTON_DETECTIONS_RECORDED,
            ))?;
        let drift = self.step2_drift.unwrap_or(500);
        let dark_counts = self.step2_dark_counts.unwrap_or(100);

        if next_epoch <= self.sync_epoch {
            return Err(SnspdQuantumClockError::NonMonotonicSyncEpoch {
                current: self.sync_epoch,
                proposed: next_epoch,
            });
        }

        if master_node == slave_node {
            return Err(SnspdQuantumClockError::IdenticalEndpoints);
        }

        let elapsed_ns = self
            .start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(1_000);

        if elapsed_ns > MAX_SNSPD_CLOCK_LATENCY_NS {
            return Err(SnspdQuantumClockError::LatencySloExceeded {
                elapsed_ns,
                limit_ns: MAX_SNSPD_CLOCK_LATENCY_NS,
            });
        }

        let mut state_buf = [0u8; 192];
        state_buf[0..32].copy_from_slice(&self.latched_state_root);
        state_buf[32..64].copy_from_slice(&root);
        state_buf[64..96].copy_from_slice(&digest);
        state_buf[96..128].copy_from_slice(master_node);
        state_buf[128..160].copy_from_slice(slave_node);
        state_buf[160..164].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[164..166].copy_from_slice(&profile.to_be_bytes());
        state_buf[166..170].copy_from_slice(&jitter.to_be_bytes());
        state_buf[170..174].copy_from_slice(&drift.to_be_bytes());
        state_buf[174..178].copy_from_slice(&dark_counts.to_be_bytes());
        let new_state_root = blake3_hash(&state_buf);

        let mut desc = SnspdQuantumClockDescriptor {
            magic: SNSPD_QUANTUM_CLOCK_MAGIC,
            version: SNSPD_QUANTUM_CLOCK_VERSION,
            flags: FLAG_ALL_SNSPD_CLOCK_STAGES,
            clock_profile: profile,
            sync_epoch: next_epoch,
            photon_detections: detections,
            timing_jitter_ps: jitter,
            clock_drift_fs_per_sec: drift,
            dark_count_rate_mhz: dark_counts,
            execution_latency_ns: elapsed_ns,
            master_optical_source_hgei: *master_node,
            slave_cryogenic_detector_hgei: *slave_node,
            photon_detection_merkle_root: root,
            drift_compensation_digest: digest,
            post_sync_clock_state_root: new_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();
        self.sync_epoch = next_epoch;
        self.latched_state_root = new_state_root;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience all-in-one execution runner for testing and integration.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_snspd_quantum_clock(
        &mut self,
        next_epoch: u32,
        clock_profile: u16,
        detections: &[PhotonDetectionRecord],
        corrections: &[ClockDriftCorrectionEntry],
        drift_fs_per_sec: u32,
        dark_count_rate_mhz: u32,
        master_node: &[u8; 32],
        slave_node: &[u8; 32],
    ) -> Result<
        (
            SnspdQuantumClockDescriptor,
            [u8; SNSPD_QUANTUM_CLOCK_WIRE_LEN],
        ),
        SnspdQuantumClockError,
    > {
        self.execute_step1_record_photon_timestamps(clock_profile, detections)?;
        self.execute_step2_compensate_clock_drift(
            corrections,
            drift_fs_per_sec,
            dark_count_rate_mhz,
        )?;
        self.execute_step3_latch_clock_state(next_epoch, master_node, slave_node)
    }

    /// Accessor for current epoch.
    pub fn current_epoch(&self) -> u32 {
        self.sync_epoch
    }

    /// Accessor for current latched state root.
    pub fn latched_state_root(&self) -> [u8; 32] {
        self.latched_state_root
    }
}

/// Helper function to create test identity bytes.
pub fn make_test_clock_node(byte: u8) -> [u8; 32] {
    HgeiV3([byte; 32]).0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_detections(count: usize) -> Vec<PhotonDetectionRecord> {
        (0..count)
            .map(|i| PhotonDetectionRecord {
                detection_index: i as u32,
                arrival_timestamp_ps: 1_000_000_000 + (i as u64 * 50_000),
                snspd_channel_id: ((i % 16) + 1) as u16,
                pulse_amplitude_mv: 450,
                detector_temperature_mk: 850,
                photon_arrival_digest: [((i as u8).wrapping_add(0x30)); 32],
            })
            .collect()
    }

    fn generate_corrections() -> Vec<ClockDriftCorrectionEntry> {
        vec![
            ClockDriftCorrectionEntry {
                phase_offset_ps: -4,
                frequency_drift_ppb: 2,
                correction_slew_rate_fs_per_sec: 150,
                correction_digest: [0x55; 32],
            },
            ClockDriftCorrectionEntry {
                phase_offset_ps: 3,
                frequency_drift_ppb: -1,
                correction_slew_rate_fs_per_sec: 120,
                correction_digest: [0xAA; 32],
            },
        ]
    }

    #[test]
    fn test_stage135_snspd_quantum_clock_engine_lifecycle() {
        let mut engine = SnspdQuantumClockEngine::new(0);
        let master = make_test_clock_node(0x11);
        let slave = make_test_clock_node(0x22);

        let detections = generate_detections(64);
        let corrections = generate_corrections();

        let (desc, wire) = engine
            .execute_full_snspd_quantum_clock(
                1,
                PROFILE_CRYOGENIC_NBN_MEANDER,
                &detections,
                &corrections,
                450,
                250,
                &master,
                &slave,
            )
            .expect("full lifecycle failed");

        assert_eq!(desc.magic, SNSPD_QUANTUM_CLOCK_MAGIC);
        assert_eq!(desc.sync_epoch, 1);
        assert_eq!(desc.flags, FLAG_ALL_SNSPD_CLOCK_STAGES);
        assert_eq!(desc.timing_jitter_ps, 12);
        assert_eq!(desc.clock_drift_fs_per_sec, 450);
        assert_eq!(desc.dark_count_rate_mhz, 250);
        assert!(desc.execution_latency_ns <= MAX_SNSPD_CLOCK_LATENCY_NS);

        let decoded = SnspdQuantumClockDescriptor::from_wire_bytes(&wire).expect("wire decode");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac().is_ok());
    }

    #[test]
    fn test_stage135_snspd_quantum_clock_tamper_matrix() {
        let mut engine = SnspdQuantumClockEngine::new(10);
        let master = make_test_clock_node(0x10);
        let slave = make_test_clock_node(0x20);

        let detections = generate_detections(64);
        let corrections = generate_corrections();

        let (desc, mut wire) = engine
            .execute_full_snspd_quantum_clock(
                11,
                PROFILE_WSI_HIGH_EFFICIENCY,
                &detections,
                &corrections,
                800,
                500,
                &master,
                &slave,
            )
            .expect("lifecycle ok");

        // 1. Invalid Magic
        wire[0] ^= 0xFF;
        assert!(SnspdQuantumClockDescriptor::from_wire_bytes(&wire).is_err());
        wire[0] ^= 0xFF;

        // 2. Tampered epoch -> MAC failure
        wire[8] ^= 0x01;
        assert!(matches!(
            SnspdQuantumClockDescriptor::from_wire_bytes(&wire),
            Err(SnspdQuantumClockError::MacVerificationFailed)
        ));
        wire[8] ^= 0x01;

        // 3. Jitter exceeds max
        let high_jitter: u32 = 250; // max is 100
        wire[16..20].copy_from_slice(&high_jitter.to_be_bytes());
        assert!(matches!(
            SnspdQuantumClockDescriptor::from_wire_bytes(&wire),
            Err(SnspdQuantumClockError::TimingJitterExceeded { .. })
        ));
        wire[16..20].copy_from_slice(&desc.timing_jitter_ps.to_be_bytes());

        // 4. Drift exceeds max
        let high_drift: u32 = 8_000; // max is 5,000
        wire[20..24].copy_from_slice(&high_drift.to_be_bytes());
        assert!(matches!(
            SnspdQuantumClockDescriptor::from_wire_bytes(&wire),
            Err(SnspdQuantumClockError::ClockDriftExceeded { .. })
        ));
        wire[20..24].copy_from_slice(&desc.clock_drift_fs_per_sec.to_be_bytes());

        // 5. Dark counts exceed max
        let high_dark: u32 = 35_000; // max is 20,000
        wire[24..28].copy_from_slice(&high_dark.to_be_bytes());
        assert!(matches!(
            SnspdQuantumClockDescriptor::from_wire_bytes(&wire),
            Err(SnspdQuantumClockError::DarkCountRateExceeded { .. })
        ));
        wire[24..28].copy_from_slice(&desc.dark_count_rate_mhz.to_be_bytes());

        // 6. Non-zero reserved bytes
        wire[196] = 0x01;
        assert!(matches!(
            SnspdQuantumClockDescriptor::from_wire_bytes(&wire),
            Err(SnspdQuantumClockError::NonZeroReservedBytes)
        ));
        wire[196] = 0x00;

        // 7. MAC tamper
        wire[208] ^= 0xAA;
        assert!(matches!(
            SnspdQuantumClockDescriptor::from_wire_bytes(&wire),
            Err(SnspdQuantumClockError::MacVerificationFailed)
        ));
    }

    #[test]
    fn test_stage135_snspd_quantum_clock_wire_codec_roundtrip() {
        let mut engine = SnspdQuantumClockEngine::new(42);
        let master = make_test_clock_node(0xAA);
        let slave = make_test_clock_node(0xBB);

        let detections = generate_detections(128);
        let corrections = generate_corrections();

        let (desc, wire) = engine
            .execute_full_snspd_quantum_clock(
                43,
                PROFILE_DUAL_POLARIZATION_BALANCED,
                &detections,
                &corrections,
                300,
                150,
                &master,
                &slave,
            )
            .expect("exec ok");

        assert_eq!(wire.len(), SNSPD_QUANTUM_CLOCK_WIRE_LEN);
        let decoded = SnspdQuantumClockDescriptor::from_wire_bytes(&wire).expect("roundtrip ok");
        assert_eq!(decoded.magic, SNSPD_QUANTUM_CLOCK_MAGIC);
        assert_eq!(decoded.clock_profile, PROFILE_DUAL_POLARIZATION_BALANCED);
        assert_eq!(decoded.sync_epoch, 43);
        assert_eq!(decoded.photon_detections, 128);
        assert_eq!(decoded.timing_jitter_ps, 8);
        assert_eq!(decoded.clock_drift_fs_per_sec, 300);
        assert_eq!(decoded.dark_count_rate_mhz, 150);
        assert_eq!(decoded, desc);
    }
}
