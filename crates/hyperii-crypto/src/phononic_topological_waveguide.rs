#![forbid(unsafe_code)]
//! # Stage 145: Phononic Topological Waveguide Quantum Acoustic Bus & Acoustic Beam Splitter Engine
//!
//! Master Specification Chapter 3, 127, Table 11.9 (`CONF-127`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements topological valley-Hall and pseudospin acoustic waveguides, chiral phonon transport,
//! robust backscattering-immune quantum acoustic routing, and low-loss on-chip acoustic beam splitters
//! for interconnecting superconducting qubits, spin ensembles, and optical optomechanical transducers.
//! Enforces lithium niobate piezo-SAW, silicon phononic crystal membrane, aluminum nitride Lamb wave,
//! and gallium arsenide optoacoustic architecture profiles, acoustic frequencies ($100..=20{,}000\text{ MHz}$),
//! topological bandgaps ($100..=5{,}000{,}000\text{ kHz}$), insertion loss limits ($10..=5{,}000\text{ mdB}$),
//! backscattering suppression ($20..=120\text{ dB}$), strictly monotonic epoch progression, and canonical
//! 240-byte wire descriptors (`HPTW`) authenticated under domain `HYPERII-V3-PHONONIC-TOPOLOGICAL-WAVEGUIDE-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 145 Phononic Topological Waveguide Engine.
pub const DOMAIN_PHONONIC_TOPOLOGICAL_WAVEGUIDE_STR: &str =
    "HYPERII-V3-PHONONIC-TOPOLOGICAL-WAVEGUIDE-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_PHONONIC_TOPOLOGICAL_WAVEGUIDE: &[u8] =
    b"HYPERII-V3-PHONONIC-TOPOLOGICAL-WAVEGUIDE-V1";

/// 4-byte wire magic `HPTW` (`[0x48, 0x50, 0x54, 0x57]`).
pub const PHONONIC_TOPOLOGICAL_WAVEGUIDE_MAGIC: [u8; 4] = [0x48, 0x50, 0x54, 0x57];

/// Canonical wire length for `PhononicTopologicalWaveguideDescriptor` (240 bytes).
pub const PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const PHONONIC_TOPOLOGICAL_WAVEGUIDE_VERSION: u8 = 1;

/// Stage flag bit 0: Phononic topological bandgap and group velocity dispersion calibrated.
pub const FLAG_TOPOLOGICAL_BANDGAP_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Valley-Chern chiral routing and acoustic beam splitting ratio resolved.
pub const FLAG_VALLEY_CHERN_ROUTING_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Quantum acoustic bus coherence and backscatter suppression latched.
pub const FLAG_ACOUSTIC_BUS_COHERENCE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Phononic topological waveguide wire descriptor sealed and epoch finalized.
pub const FLAG_PHONONIC_WAVEGUIDE_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_PHONONIC_STAGES: u8 = FLAG_TOPOLOGICAL_BANDGAP_CALIBRATED
    | FLAG_VALLEY_CHERN_ROUTING_RESOLVED
    | FLAG_ACOUSTIC_BUS_COHERENCE_LATCHED
    | FLAG_PHONONIC_WAVEGUIDE_SEALED;

/// Profile 1: Lithium Niobate ($LiNbO_3$) Thin-Film Piezo-SAW Topological Edge Waveguide.
pub const PROFILE_LITHIUM_NIOBATE_PIEZO_SAW: u16 = 1;
/// Profile 2: Silicon Phononic Crystal Snowflake Membrane with Pseudospin Valley Hall Protection.
pub const PROFILE_SILICON_PHONONIC_CRYSTAL_MEMBRANE: u16 = 2;
/// Profile 3: Aluminum Nitride (AlN) High-Overtone Piezoelectric Lamb Wave Resonator Bus.
pub const PROFILE_ALUMINUM_NITRIDE_LAMB_WAVE: u16 = 3;
/// Profile 4: Gallium Arsenide (GaAs) Optoacoustic Heterostructure with Embedded Quantum Dots.
pub const PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC: u16 = 4;

/// Minimum allowable acoustic waveguide site count (`16` sites).
pub const MIN_PHONONIC_WAVEGUIDE_SITES: u32 = 16;
/// Maximum allowable acoustic waveguide site count (`4,096` sites).
pub const MAX_PHONONIC_WAVEGUIDE_SITES: u32 = 4_096;

/// Minimum acoustic carrier frequency in megahertz (`100 MHz` = `0.1 GHz`).
pub const MIN_ACOUSTIC_FREQUENCY_MHZ: u32 = 100;
/// Maximum acoustic carrier frequency in megahertz (`20,000 MHz` = `20.0 GHz`).
pub const MAX_ACOUSTIC_FREQUENCY_MHZ: u32 = 20_000;

/// Minimum valley Chern topological bandgap width in kilohertz (`100 kHz`).
pub const MIN_TOPOLOGICAL_BANDGAP_KHZ: u32 = 100;
/// Maximum valley Chern topological bandgap width in kilohertz (`5,000,000 kHz` = `5.0 GHz`).
pub const MAX_TOPOLOGICAL_BANDGAP_KHZ: u32 = 5_000_000;

/// Minimum acoustic transmission insertion loss in milli-decibels (`10 mdB` = `0.01 dB`).
pub const MIN_INSERTION_LOSS_MDB: u16 = 10;
/// Maximum allowable acoustic transmission insertion loss in milli-decibels (`5,000 mdB` = `5.00 dB`).
pub const MAX_INSERTION_LOSS_MDB: u16 = 5_000;

/// Minimum backscattering suppression ratio in decibels (`20 dB`).
pub const MIN_BACKSCATTER_SUPPRESSION_DB: u16 = 20;
/// Maximum backscattering suppression ratio in decibels (`120 dB`).
pub const MAX_BACKSCATTER_SUPPRESSION_DB: u16 = 120;

/// Minimum phonon coherence time in microseconds (`1 us`).
pub const MIN_PHONON_COHERENCE_US: u32 = 1;
/// Maximum phonon coherence time in microseconds (`100,000 us` = `100 ms`).
pub const MAX_PHONON_COHERENCE_US: u32 = 100_000;

/// Maximum execution latency SLO for phononic waveguide lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_PHONONIC_LATENCY_NS: u64 = 10_000_000;

/// Individual phononic topological dispersion and group velocity calibration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhononicDispersionCalibrationEntry {
    /// Zero-based site index along the acoustic waveguide boundary.
    pub site_index: u32,
    /// Center acoustic frequency in megahertz ($100..=20{,}000\text{ MHz}$).
    pub acoustic_frequency_mhz: u32,
    /// Acoustic group velocity in meters per second ($500..=6{,}000\text{ m/s}$).
    pub group_velocity_m_per_s: u32,
    /// Topological bandgap width in kilohertz ($100..=5{,}000{,}000\text{ kHz}$).
    pub topological_bandgap_khz: u32,
    /// Valley Chern invariant in permille ($\pm 1{,}000‰$ for quantized edge states).
    pub valley_chern_index_permille: i16,
    /// Phononic dispersion measurement commitment digest.
    pub site_digest: [u8; 32],
}

/// Acoustic beam splitter directional coupler and quantum routing telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcousticBeamSplitterTelemetryEntry {
    /// Zero-based junction identifier ($0..=63$).
    pub junction_id: u16,
    /// Power splitting ratio in permille ($0..=1{,}000‰$, $500‰$ = 50:50 hybrid).
    pub splitting_ratio_permille: u16,
    /// Insertion loss in milli-decibels ($10..=5{,}000\text{ mdB}$).
    pub insertion_loss_mdb: u16,
    /// Backscattering suppression ratio in decibels ($20..=120\text{ dB}$).
    pub backscatter_suppression_db: u16,
    /// Phonon acoustic coherence lifetime in microseconds ($1..=100{,}000\text{ }\mu\text{s}$).
    pub phonon_coherence_us: u32,
    /// Beam splitter telemetry commitment digest.
    pub junction_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 145 Phononic Topological Waveguide Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PhononicTopologicalWaveguideDescriptor {
    /// Magic identifier bytes (`HPTW` = `[0x48, 0x50, 0x54, 0x57]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Waveguide architecture profile (`PROFILE_*`, 1..=4).
    pub waveguide_profile: u16,
    /// Strictly monotonic waveguide epoch counter ($E_{i+1} > E_i$).
    pub waveguide_epoch: u32,
    /// Total evaluated waveguide sites ($16..=4{,}096$).
    pub site_count: u32,
    /// Acoustic center frequency in megahertz ($100..=20{,}000\text{ MHz}$).
    pub acoustic_frequency_mhz: u32,
    /// Topological bandgap width in kilohertz ($100..=5{,}000{,}000\text{ kHz}$).
    pub topological_bandgap_khz: u32,
    /// Measured insertion loss in milli-decibels ($10..=5{,}000\text{ mdB}$).
    pub insertion_loss_mdb: u16,
    /// Backscattering suppression ratio in decibels ($20..=120\text{ dB}$).
    pub backscatter_suppression_db: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the source acoustic transducer node.
    pub source_transducer_node_hgei: [u8; 32],
    /// HGEI identity of the destination acoustic collector node.
    pub destination_collector_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all phononic dispersion calibration entries.
    pub phononic_dispersion_merkle_root: [u8; 32],
    /// Digest over all acoustic beam splitter telemetry entries.
    pub acoustic_beam_splitter_digest: [u8; 32],
    /// Latched post-phononic state root binding previous epoch and current telemetry.
    pub latched_post_phononic_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for PhononicTopologicalWaveguideDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhononicTopologicalWaveguideDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("waveguide_profile", &self.waveguide_profile)
            .field("waveguide_epoch", &self.waveguide_epoch)
            .field("site_count", &self.site_count)
            .field("acoustic_frequency_mhz", &self.acoustic_frequency_mhz)
            .field("topological_bandgap_khz", &self.topological_bandgap_khz)
            .field("insertion_loss_mdb", &self.insertion_loss_mdb)
            .field(
                "backscatter_suppression_db",
                &self.backscatter_suppression_db,
            )
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "source_transducer_node_hgei",
                &format_args!("{:02X?}...", &self.source_transducer_node_hgei[0..4]),
            )
            .field(
                "destination_collector_node_hgei",
                &format_args!("{:02X?}...", &self.destination_collector_node_hgei[0..4]),
            )
            .field(
                "phononic_dispersion_merkle_root",
                &format_args!("{:02X?}...", &self.phononic_dispersion_merkle_root[0..4]),
            )
            .field(
                "acoustic_beam_splitter_digest",
                &format_args!("{:02X?}...", &self.acoustic_beam_splitter_digest[0..4]),
            )
            .field(
                "latched_post_phononic_state_root",
                &format_args!("{:02X?}...", &self.latched_post_phononic_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Phononic Topological Waveguide Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhononicTopologicalWaveguideError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid waveguide architecture profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicPhononicEpoch { current: u32, next: u32 },
    /// Waveguide site count out of bounds.
    InvalidSiteCount { count: u32, min: u32, max: u32 },
    /// Acoustic frequency out of bounds.
    InvalidAcousticFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Topological bandgap width out of bounds.
    InvalidTopologicalBandgap {
        bandgap_khz: u32,
        min: u32,
        max: u32,
    },
    /// Insertion loss out of bounds.
    InvalidInsertionLoss { loss_mdb: u16, min: u16, max: u16 },
    /// Backscattering suppression ratio out of bounds.
    InvalidBackscatterSuppression {
        suppression_db: u16,
        min: u16,
        max: u16,
    },
    /// Phonon coherence time out of bounds.
    InvalidPhononCoherence {
        coherence_us: u32,
        min: u32,
        max: u32,
    },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (source transducer node == destination collector node).
    EndpointCollision([u8; 32]),
    /// Wire serialization buffer length mismatch.
    WireLengthMismatch { actual: usize, expected: usize },
    /// Non-zero reserved padding bytes detected in wire buffer.
    NonZeroReservedBytes,
    /// BLAKE3 keyed MAC verification failure.
    MacVerificationFailed,
    /// Lifecycle step executed out of order.
    LifecycleOutOfOrder(&'static str),
}

impl fmt::Display for PhononicTopologicalWaveguideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(
                f,
                "Invalid Phononic magic: {:02X?}, expected 'HPTW'",
                m
            ),
            Self::UnsupportedVersion(v) => write!(
                f,
                "Unsupported Phononic version: {v}, expected {PHONONIC_TOPOLOGICAL_WAVEGUIDE_VERSION}"
            ),
            Self::IncompleteFlags(fl) => write!(
                f,
                "Incomplete lifecycle flags: 0x{fl:02X}, expected 0x{FLAG_ALL_PHONONIC_STAGES:02X}"
            ),
            Self::InvalidProfile(p) => write!(
                f,
                "Invalid Phononic profile: {p}, valid: {PROFILE_LITHIUM_NIOBATE_PIEZO_SAW}..={PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC}"
            ),
            Self::NonMonotonicPhononicEpoch { current, next } => write!(
                f,
                "Non-monotonic Phononic epoch regression: current={current}, next={next}"
            ),
            Self::InvalidSiteCount { count, min, max } => write!(
                f,
                "Waveguide site count {count} out of bounds [{min}..={max}]"
            ),
            Self::InvalidAcousticFrequency { freq_mhz, min, max } => write!(
                f,
                "Acoustic frequency {freq_mhz} MHz out of bounds [{min}..={max} MHz]"
            ),
            Self::InvalidTopologicalBandgap {
                bandgap_khz,
                min,
                max,
            } => write!(
                f,
                "Topological bandgap {bandgap_khz} kHz out of bounds [{min}..={max} kHz]"
            ),
            Self::InvalidInsertionLoss { loss_mdb, min, max } => write!(
                f,
                "Insertion loss {loss_mdb} mdB out of bounds [{min}..={max} mdB]"
            ),
            Self::InvalidBackscatterSuppression {
                suppression_db,
                min,
                max,
            } => write!(
                f,
                "Backscattering suppression {suppression_db} dB out of bounds [{min}..={max} dB]"
            ),
            Self::InvalidPhononCoherence {
                coherence_us,
                min,
                max,
            } => write!(
                f,
                "Phonon coherence time {coherence_us} us out of bounds [{min}..={max} us]"
            ),
            Self::ExecutionLatencyExceeded {
                latency_ns,
                limit_ns,
            } => write!(
                f,
                "Execution latency {latency_ns} ns exceeded SLO budget {limit_ns} ns"
            ),
            Self::EndpointCollision(hgei) => write!(
                f,
                "Endpoint collision: transducer and collector nodes are identical: {:02X?}",
                hgei
            ),
            Self::WireLengthMismatch { actual, expected } => write!(
                f,
                "Wire length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::NonZeroReservedBytes => write!(f, "Reserved padding bytes must be all zero"),
            Self::MacVerificationFailed => {
                write!(f, "BLAKE3 keyed MAC verification failed: payload corrupted")
            }
            Self::LifecycleOutOfOrder(msg) => write!(f, "Lifecycle step out of order: {msg}"),
        }
    }
}

impl std::error::Error for PhononicTopologicalWaveguideError {}

impl PhononicTopologicalWaveguideDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(transducer_node: &[u8; 32], collector_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(transducer_node);
        key_material[32..64].copy_from_slice(collector_node);
        blake3_derive_key(DOMAIN_PHONONIC_TOPOLOGICAL_WAVEGUIDE_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN] {
        let mut out = [0u8; PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.waveguide_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.waveguide_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.site_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.acoustic_frequency_mhz.to_be_bytes());
        out[20..24].copy_from_slice(&self.topological_bandgap_khz.to_be_bytes());
        out[24..26].copy_from_slice(&self.insertion_loss_mdb.to_be_bytes());
        out[26..28].copy_from_slice(&self.backscatter_suppression_db.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.source_transducer_node_hgei);
        out[68..100].copy_from_slice(&self.destination_collector_node_hgei);
        out[100..132].copy_from_slice(&self.phononic_dispersion_merkle_root);
        out[132..164].copy_from_slice(&self.acoustic_beam_splitter_digest);
        out[164..196].copy_from_slice(&self.latched_post_phononic_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, PhononicTopologicalWaveguideError> {
        if bytes.len() != PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN {
            return Err(PhononicTopologicalWaveguideError::WireLengthMismatch {
                actual: bytes.len(),
                expected: PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != PHONONIC_TOPOLOGICAL_WAVEGUIDE_MAGIC {
            return Err(PhononicTopologicalWaveguideError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != PHONONIC_TOPOLOGICAL_WAVEGUIDE_VERSION {
            return Err(PhononicTopologicalWaveguideError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_PHONONIC_STAGES {
            return Err(PhononicTopologicalWaveguideError::IncompleteFlags(flags));
        }

        let waveguide_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LITHIUM_NIOBATE_PIEZO_SAW..=PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC)
            .contains(&waveguide_profile)
        {
            return Err(PhononicTopologicalWaveguideError::InvalidProfile(
                waveguide_profile,
            ));
        }

        let waveguide_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let site_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_PHONONIC_WAVEGUIDE_SITES..=MAX_PHONONIC_WAVEGUIDE_SITES).contains(&site_count) {
            return Err(PhononicTopologicalWaveguideError::InvalidSiteCount {
                count: site_count,
                min: MIN_PHONONIC_WAVEGUIDE_SITES,
                max: MAX_PHONONIC_WAVEGUIDE_SITES,
            });
        }

        let acoustic_frequency_mhz =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_ACOUSTIC_FREQUENCY_MHZ..=MAX_ACOUSTIC_FREQUENCY_MHZ)
            .contains(&acoustic_frequency_mhz)
        {
            return Err(
                PhononicTopologicalWaveguideError::InvalidAcousticFrequency {
                    freq_mhz: acoustic_frequency_mhz,
                    min: MIN_ACOUSTIC_FREQUENCY_MHZ,
                    max: MAX_ACOUSTIC_FREQUENCY_MHZ,
                },
            );
        }

        let topological_bandgap_khz =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_TOPOLOGICAL_BANDGAP_KHZ..=MAX_TOPOLOGICAL_BANDGAP_KHZ)
            .contains(&topological_bandgap_khz)
        {
            return Err(
                PhononicTopologicalWaveguideError::InvalidTopologicalBandgap {
                    bandgap_khz: topological_bandgap_khz,
                    min: MIN_TOPOLOGICAL_BANDGAP_KHZ,
                    max: MAX_TOPOLOGICAL_BANDGAP_KHZ,
                },
            );
        }

        let insertion_loss_mdb = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_INSERTION_LOSS_MDB..=MAX_INSERTION_LOSS_MDB).contains(&insertion_loss_mdb) {
            return Err(PhononicTopologicalWaveguideError::InvalidInsertionLoss {
                loss_mdb: insertion_loss_mdb,
                min: MIN_INSERTION_LOSS_MDB,
                max: MAX_INSERTION_LOSS_MDB,
            });
        }

        let backscatter_suppression_db = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_BACKSCATTER_SUPPRESSION_DB..=MAX_BACKSCATTER_SUPPRESSION_DB)
            .contains(&backscatter_suppression_db)
        {
            return Err(
                PhononicTopologicalWaveguideError::InvalidBackscatterSuppression {
                    suppression_db: backscatter_suppression_db,
                    min: MIN_BACKSCATTER_SUPPRESSION_DB,
                    max: MAX_BACKSCATTER_SUPPRESSION_DB,
                },
            );
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_PHONONIC_LATENCY_NS {
            return Err(
                PhononicTopologicalWaveguideError::ExecutionLatencyExceeded {
                    latency_ns: execution_latency_ns,
                    limit_ns: MAX_PHONONIC_LATENCY_NS,
                },
            );
        }

        let mut source_transducer_node_hgei = [0u8; 32];
        source_transducer_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut destination_collector_node_hgei = [0u8; 32];
        destination_collector_node_hgei.copy_from_slice(&bytes[68..100]);

        if source_transducer_node_hgei == destination_collector_node_hgei {
            return Err(PhononicTopologicalWaveguideError::EndpointCollision(
                source_transducer_node_hgei,
            ));
        }

        let mut phononic_dispersion_merkle_root = [0u8; 32];
        phononic_dispersion_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut acoustic_beam_splitter_digest = [0u8; 32];
        acoustic_beam_splitter_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_phononic_state_root = [0u8; 32];
        latched_post_phononic_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(PhononicTopologicalWaveguideError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let key = Self::derive_mac_key(
            &source_transducer_node_hgei,
            &destination_collector_node_hgei,
        );
        let expected_mac = blake3_keyed_hash(&key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(PhononicTopologicalWaveguideError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            waveguide_profile,
            waveguide_epoch,
            site_count,
            acoustic_frequency_mhz,
            topological_bandgap_khz,
            insertion_loss_mdb,
            backscatter_suppression_db,
            execution_latency_ns,
            source_transducer_node_hgei,
            destination_collector_node_hgei,
            phononic_dispersion_merkle_root,
            acoustic_beam_splitter_digest,
            latched_post_phononic_state_root,
            reserved,
            mac,
        })
    }

    /// Verifies the cryptographic BLAKE3 keyed MAC of this descriptor.
    pub fn verify_mac(&self) -> Result<(), PhononicTopologicalWaveguideError> {
        let key = Self::derive_mac_key(
            &self.source_transducer_node_hgei,
            &self.destination_collector_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let expected = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected {
            Ok(())
        } else {
            Err(PhononicTopologicalWaveguideError::MacVerificationFailed)
        }
    }
}

/// Verification and execution engine for Stage 145 Phononic Topological Waveguide Engine.
pub struct PhononicTopologicalWaveguideEngine {
    current_epoch: u32,
    stage_flags: u8,
    active_profile: Option<u16>,
    phononic_dispersion_merkle_root: Option<[u8; 32]>,
    cached_site_count: u32,
    cached_acoustic_freq_mhz: u32,
    cached_topological_bandgap_khz: u32,
    acoustic_beam_splitter_digest: Option<[u8; 32]>,
    cached_insertion_loss_mdb: u16,
    cached_backscatter_suppression_db: u16,
    latched_descriptor: Option<PhononicTopologicalWaveguideDescriptor>,
}

impl PhononicTopologicalWaveguideEngine {
    /// Constructs a new engine initialized at the specified epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            stage_flags: 0,
            active_profile: None,
            phononic_dispersion_merkle_root: None,
            cached_site_count: 0,
            cached_acoustic_freq_mhz: 0,
            cached_topological_bandgap_khz: 0,
            acoustic_beam_splitter_digest: None,
            cached_insertion_loss_mdb: 0,
            cached_backscatter_suppression_db: 0,
            latched_descriptor: None,
        }
    }

    /// Current monotonic waveguide epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Current lifecycle stage flags bitmask.
    pub fn stage_flags(&self) -> u8 {
        self.stage_flags
    }

    /// Most recently latched wire descriptor.
    pub fn latched_descriptor(&self) -> Option<&PhononicTopologicalWaveguideDescriptor> {
        self.latched_descriptor.as_ref()
    }

    /// Computes a binary pairwise Merkle tree root over dispersion calibration entries.
    pub fn compute_dispersion_calibration_merkle_root(
        entries: &[PhononicDispersionCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|entry| {
                let mut buf = Vec::with_capacity(50);
                buf.extend_from_slice(&entry.site_index.to_be_bytes());
                buf.extend_from_slice(&entry.acoustic_frequency_mhz.to_be_bytes());
                buf.extend_from_slice(&entry.group_velocity_m_per_s.to_be_bytes());
                buf.extend_from_slice(&entry.topological_bandgap_khz.to_be_bytes());
                buf.extend_from_slice(&entry.valley_chern_index_permille.to_be_bytes());
                buf.extend_from_slice(&entry.site_digest);
                blake3_hash(&buf)
            })
            .collect();

        while layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_layer.push(blake3_hash(&combined));
                } else {
                    next_layer.push(chunk[0]);
                }
            }
            layer = next_layer;
        }

        layer[0]
    }

    /// Computes a BLAKE3 commitment digest over acoustic beam splitter telemetry entries.
    pub fn compute_acoustic_beam_splitter_digest(
        entries: &[AcousticBeamSplitterTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(entries.len() * 44);
        for entry in entries {
            buf.extend_from_slice(&entry.junction_id.to_be_bytes());
            buf.extend_from_slice(&entry.splitting_ratio_permille.to_be_bytes());
            buf.extend_from_slice(&entry.insertion_loss_mdb.to_be_bytes());
            buf.extend_from_slice(&entry.backscatter_suppression_db.to_be_bytes());
            buf.extend_from_slice(&entry.phonon_coherence_us.to_be_bytes());
            buf.extend_from_slice(&entry.junction_digest);
        }
        blake3_hash(&buf)
    }

    /// Step 1: Phononic topological dispersion calibration and bandgap verification.
    pub fn execute_step1_calibrate_topological_dispersion(
        &mut self,
        profile: u16,
        entries: &[PhononicDispersionCalibrationEntry],
        acoustic_frequency_mhz: u32,
        topological_bandgap_khz: u32,
    ) -> Result<[u8; 32], PhononicTopologicalWaveguideError> {
        if !(PROFILE_LITHIUM_NIOBATE_PIEZO_SAW..=PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC)
            .contains(&profile)
        {
            return Err(PhononicTopologicalWaveguideError::InvalidProfile(profile));
        }

        let site_count = entries.len() as u32;
        if !(MIN_PHONONIC_WAVEGUIDE_SITES..=MAX_PHONONIC_WAVEGUIDE_SITES).contains(&site_count) {
            return Err(PhononicTopologicalWaveguideError::InvalidSiteCount {
                count: site_count,
                min: MIN_PHONONIC_WAVEGUIDE_SITES,
                max: MAX_PHONONIC_WAVEGUIDE_SITES,
            });
        }

        if !(MIN_ACOUSTIC_FREQUENCY_MHZ..=MAX_ACOUSTIC_FREQUENCY_MHZ)
            .contains(&acoustic_frequency_mhz)
        {
            return Err(
                PhononicTopologicalWaveguideError::InvalidAcousticFrequency {
                    freq_mhz: acoustic_frequency_mhz,
                    min: MIN_ACOUSTIC_FREQUENCY_MHZ,
                    max: MAX_ACOUSTIC_FREQUENCY_MHZ,
                },
            );
        }

        if !(MIN_TOPOLOGICAL_BANDGAP_KHZ..=MAX_TOPOLOGICAL_BANDGAP_KHZ)
            .contains(&topological_bandgap_khz)
        {
            return Err(
                PhononicTopologicalWaveguideError::InvalidTopologicalBandgap {
                    bandgap_khz: topological_bandgap_khz,
                    min: MIN_TOPOLOGICAL_BANDGAP_KHZ,
                    max: MAX_TOPOLOGICAL_BANDGAP_KHZ,
                },
            );
        }

        let merkle_root = Self::compute_dispersion_calibration_merkle_root(entries);

        self.active_profile = Some(profile);
        self.phononic_dispersion_merkle_root = Some(merkle_root);
        self.cached_site_count = site_count;
        self.cached_acoustic_freq_mhz = acoustic_frequency_mhz;
        self.cached_topological_bandgap_khz = topological_bandgap_khz;
        self.stage_flags |= FLAG_TOPOLOGICAL_BANDGAP_CALIBRATED;

        Ok(merkle_root)
    }

    /// Step 2: Valley-Chern chiral routing and acoustic beam splitting telemetry synthesis.
    pub fn execute_step2_resolve_valley_chern_routing(
        &mut self,
        entries: &[AcousticBeamSplitterTelemetryEntry],
        insertion_loss_mdb: u16,
        backscatter_suppression_db: u16,
    ) -> Result<[u8; 32], PhononicTopologicalWaveguideError> {
        if (self.stage_flags & FLAG_TOPOLOGICAL_BANDGAP_CALIBRATED) == 0 {
            return Err(PhononicTopologicalWaveguideError::LifecycleOutOfOrder(
                "Step 1 (Topological Dispersion Calibration) must precede Step 2",
            ));
        }

        if entries.is_empty() {
            return Err(PhononicTopologicalWaveguideError::InvalidInsertionLoss {
                loss_mdb: 0,
                min: MIN_INSERTION_LOSS_MDB,
                max: MAX_INSERTION_LOSS_MDB,
            });
        }

        if !(MIN_INSERTION_LOSS_MDB..=MAX_INSERTION_LOSS_MDB).contains(&insertion_loss_mdb) {
            return Err(PhononicTopologicalWaveguideError::InvalidInsertionLoss {
                loss_mdb: insertion_loss_mdb,
                min: MIN_INSERTION_LOSS_MDB,
                max: MAX_INSERTION_LOSS_MDB,
            });
        }

        if !(MIN_BACKSCATTER_SUPPRESSION_DB..=MAX_BACKSCATTER_SUPPRESSION_DB)
            .contains(&backscatter_suppression_db)
        {
            return Err(
                PhononicTopologicalWaveguideError::InvalidBackscatterSuppression {
                    suppression_db: backscatter_suppression_db,
                    min: MIN_BACKSCATTER_SUPPRESSION_DB,
                    max: MAX_BACKSCATTER_SUPPRESSION_DB,
                },
            );
        }

        for entry in entries {
            if !(MIN_PHONON_COHERENCE_US..=MAX_PHONON_COHERENCE_US)
                .contains(&entry.phonon_coherence_us)
            {
                return Err(PhononicTopologicalWaveguideError::InvalidPhononCoherence {
                    coherence_us: entry.phonon_coherence_us,
                    min: MIN_PHONON_COHERENCE_US,
                    max: MAX_PHONON_COHERENCE_US,
                });
            }
        }

        let routing_digest = Self::compute_acoustic_beam_splitter_digest(entries);

        self.acoustic_beam_splitter_digest = Some(routing_digest);
        self.cached_insertion_loss_mdb = insertion_loss_mdb;
        self.cached_backscatter_suppression_db = backscatter_suppression_db;
        self.stage_flags |= FLAG_VALLEY_CHERN_ROUTING_RESOLVED;

        Ok(routing_digest)
    }

    /// Step 3: Quantum acoustic bus state latching, monotonic epoch progression, and wire sealing.
    pub fn execute_step3_latch_acoustic_bus_state(
        &mut self,
        next_epoch: u32,
        source_transducer: HgeiV3,
        destination_collector: HgeiV3,
        start_time: Instant,
    ) -> Result<PhononicTopologicalWaveguideDescriptor, PhononicTopologicalWaveguideError> {
        if (self.stage_flags & FLAG_VALLEY_CHERN_ROUTING_RESOLVED) == 0 {
            return Err(PhononicTopologicalWaveguideError::LifecycleOutOfOrder(
                "Step 2 (Valley-Chern Routing Resolution) must precede Step 3",
            ));
        }

        if next_epoch <= self.current_epoch {
            return Err(
                PhononicTopologicalWaveguideError::NonMonotonicPhononicEpoch {
                    current: self.current_epoch,
                    next: next_epoch,
                },
            );
        }

        if source_transducer == destination_collector {
            return Err(PhononicTopologicalWaveguideError::EndpointCollision(
                source_transducer.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_PHONONIC_LATENCY_NS {
            return Err(
                PhononicTopologicalWaveguideError::ExecutionLatencyExceeded {
                    latency_ns: elapsed_ns,
                    limit_ns: MAX_PHONONIC_LATENCY_NS,
                },
            );
        }

        let profile =
            self.active_profile
                .ok_or(PhononicTopologicalWaveguideError::LifecycleOutOfOrder(
                    "Missing active Phononic waveguide profile",
                ))?;
        let dispersion_root = self.phononic_dispersion_merkle_root.ok_or(
            PhononicTopologicalWaveguideError::LifecycleOutOfOrder(
                "Missing phononic dispersion Merkle root",
            ),
        )?;
        let routing_digest = self.acoustic_beam_splitter_digest.ok_or(
            PhononicTopologicalWaveguideError::LifecycleOutOfOrder(
                "Missing acoustic beam splitter digest",
            ),
        )?;

        // Latched post-phononic state root: binding previous epoch, dispersion root, and routing digest.
        let mut state_buf = [0u8; 72];
        state_buf[0..4].copy_from_slice(&self.current_epoch.to_be_bytes());
        state_buf[4..8].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[8..40].copy_from_slice(&dispersion_root);
        state_buf[40..72].copy_from_slice(&routing_digest);
        let post_state_root = blake3_hash(&state_buf);

        let final_flags = FLAG_ALL_PHONONIC_STAGES;

        let mut desc = PhononicTopologicalWaveguideDescriptor {
            magic: PHONONIC_TOPOLOGICAL_WAVEGUIDE_MAGIC,
            version: PHONONIC_TOPOLOGICAL_WAVEGUIDE_VERSION,
            flags: final_flags,
            waveguide_profile: profile,
            waveguide_epoch: next_epoch,
            site_count: self.cached_site_count,
            acoustic_frequency_mhz: self.cached_acoustic_freq_mhz,
            topological_bandgap_khz: self.cached_topological_bandgap_khz,
            insertion_loss_mdb: self.cached_insertion_loss_mdb,
            backscatter_suppression_db: self.cached_backscatter_suppression_db,
            execution_latency_ns: elapsed_ns,
            source_transducer_node_hgei: source_transducer.0,
            destination_collector_node_hgei: destination_collector.0,
            phononic_dispersion_merkle_root: dispersion_root,
            acoustic_beam_splitter_digest: routing_digest,
            latched_post_phononic_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key = PhononicTopologicalWaveguideDescriptor::derive_mac_key(
            &source_transducer.0,
            &destination_collector.0,
        );
        let serialized = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &serialized[0..208]);

        self.current_epoch = next_epoch;
        self.stage_flags = final_flags;
        self.latched_descriptor = Some(desc);

        Ok(desc)
    }

    /// Executes the full 3-step lifecycle in a single unified operation.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_phononic_lifecycle(
        &mut self,
        profile: u16,
        next_epoch: u32,
        source_transducer: HgeiV3,
        destination_collector: HgeiV3,
        dispersion_entries: &[PhononicDispersionCalibrationEntry],
        acoustic_frequency_mhz: u32,
        topological_bandgap_khz: u32,
        routing_entries: &[AcousticBeamSplitterTelemetryEntry],
        insertion_loss_mdb: u16,
        backscatter_suppression_db: u16,
    ) -> Result<PhononicTopologicalWaveguideDescriptor, PhononicTopologicalWaveguideError> {
        let start = Instant::now();
        self.execute_step1_calibrate_topological_dispersion(
            profile,
            dispersion_entries,
            acoustic_frequency_mhz,
            topological_bandgap_khz,
        )?;
        self.execute_step2_resolve_valley_chern_routing(
            routing_entries,
            insertion_loss_mdb,
            backscatter_suppression_db,
        )?;
        self.execute_step3_latch_acoustic_bus_state(
            next_epoch,
            source_transducer,
            destination_collector,
            start,
        )
    }
}

/// Constructs a deterministic test HGEI node identity for phononic waveguide tests.
pub fn make_test_phononic_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_dispersion_entries(count: usize) -> Vec<PhononicDispersionCalibrationEntry> {
        (0..count)
            .map(|i| PhononDispersionCalibrationEntry {
                site_index: i as u32,
                acoustic_frequency_mhz: 3_500 + ((i as u32 % 20) * 50),
                group_velocity_m_per_s: 3_200 + ((i as u32 % 10) * 40),
                topological_bandgap_khz: 450_000 + ((i as u32 % 15) * 5_000),
                valley_chern_index_permille: 1_000,
                site_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
            })
            .collect()
    }

    use PhononicDispersionCalibrationEntry as PhononDispersionCalibrationEntry;

    fn sample_routing_entries(count: usize) -> Vec<AcousticBeamSplitterTelemetryEntry> {
        (0..count)
            .map(|i| AcousticBeamSplitterTelemetryEntry {
                junction_id: i as u16,
                splitting_ratio_permille: 500,
                insertion_loss_mdb: 85 + (i as u16 % 10),
                backscatter_suppression_db: 65 + (i as u16 % 5),
                phonon_coherence_us: 1_500 + ((i as u32 % 10) * 100),
                junction_digest: [(((i + 1) * 43) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage145_phononic_waveguide_lifecycle_and_wire_roundtrip() {
        let mut engine = PhononicTopologicalWaveguideEngine::new(0);
        let source = make_test_phononic_node(0x22);
        let dest = make_test_phononic_node(0x33);

        let disp_entries = sample_dispersion_entries(64);
        let routing_entries = sample_routing_entries(8);

        let desc = engine
            .execute_full_phononic_lifecycle(
                PROFILE_LITHIUM_NIOBATE_PIEZO_SAW,
                1,
                source,
                dest,
                &disp_entries,
                3_500,
                450_000,
                &routing_entries,
                85,
                65,
            )
            .expect("Full phononic lifecycle should succeed");

        assert_eq!(desc.magic, PHONONIC_TOPOLOGICAL_WAVEGUIDE_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_PHONONIC_STAGES);
        assert_eq!(desc.waveguide_profile, PROFILE_LITHIUM_NIOBATE_PIEZO_SAW);
        assert_eq!(desc.waveguide_epoch, 1);
        assert_eq!(desc.site_count, 64);
        assert_eq!(desc.acoustic_frequency_mhz, 3_500);
        assert_eq!(desc.topological_bandgap_khz, 450_000);
        assert_eq!(desc.insertion_loss_mdb, 85);
        assert_eq!(desc.backscatter_suppression_db, 65);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN);

        let parsed = PhononicTopologicalWaveguideDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage145_phononic_waveguide_bounds_and_validations() {
        let mut engine = PhononicTopologicalWaveguideEngine::new(2);
        let source = make_test_phononic_node(0x44);
        let dest = make_test_phononic_node(0x55);

        // Site count underflow
        let disp_too_few = sample_dispersion_entries(8);
        let err = engine.execute_step1_calibrate_topological_dispersion(
            PROFILE_SILICON_PHONONIC_CRYSTAL_MEMBRANE,
            &disp_too_few,
            2_000,
            200_000,
        );
        assert!(matches!(
            err,
            Err(PhononicTopologicalWaveguideError::InvalidSiteCount { .. })
        ));

        // Invalid profile
        let disp_ok = sample_dispersion_entries(32);
        let err =
            engine.execute_step1_calibrate_topological_dispersion(999, &disp_ok, 2_000, 200_000);
        assert!(matches!(
            err,
            Err(PhononicTopologicalWaveguideError::InvalidProfile(999))
        ));

        // Step 1 success
        engine
            .execute_step1_calibrate_topological_dispersion(
                PROFILE_ALUMINUM_NITRIDE_LAMB_WAVE,
                &disp_ok,
                2_000,
                200_000,
            )
            .expect("Step 1 should pass");

        // Invalid insertion loss
        let routing_entries = sample_routing_entries(4);
        let err = engine.execute_step2_resolve_valley_chern_routing(
            &routing_entries,
            6_000, // max is 5000
            50,
        );
        assert!(matches!(
            err,
            Err(PhononicTopologicalWaveguideError::InvalidInsertionLoss { .. })
        ));

        // Step 2 success
        engine
            .execute_step2_resolve_valley_chern_routing(&routing_entries, 120, 50)
            .expect("Step 2 should pass");

        // Non-monotonic epoch regression (2 <= 2)
        let err = engine.execute_step3_latch_acoustic_bus_state(2, source, dest, Instant::now());
        assert!(matches!(
            err,
            Err(PhononicTopologicalWaveguideError::NonMonotonicPhononicEpoch { .. })
        ));

        // Endpoint collision
        let err = engine.execute_step3_latch_acoustic_bus_state(3, source, source, Instant::now());
        assert!(matches!(
            err,
            Err(PhononicTopologicalWaveguideError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage145_phononic_waveguide_16_point_tamper_matrix() {
        let mut engine = PhononicTopologicalWaveguideEngine::new(0);
        let source = make_test_phononic_node(0x66);
        let dest = make_test_phononic_node(0x77);

        let disp_entries = sample_dispersion_entries(32);
        let routing_entries = sample_routing_entries(4);

        let desc = engine
            .execute_full_phononic_lifecycle(
                PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC,
                1,
                source,
                dest,
                &disp_entries,
                4_000,
                300_000,
                &routing_entries,
                95,
                70,
            )
            .expect("Valid lifecycle");

        let canonical_wire = desc.to_wire_bytes();

        let tamper_indices = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            6,   // Profile MSB
            8,   // Epoch byte
            12,  // Site count
            16,  // Acoustic freq
            20,  // Bandgap
            24,  // Insertion loss
            26,  // Backscatter suppression
            36,  // Source HGEI byte
            68,  // Dest HGEI byte
            100, // Merkle root byte
            132, // Routing digest byte
            196, // Reserved padding byte
            208, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0x3C;
            let result = PhononicTopologicalWaveguideDescriptor::from_wire_bytes(&corrupted);
            assert!(
                result.is_err(),
                "Tamper at byte offset {idx} was not rejected"
            );
        }
    }
}
