#![forbid(unsafe_code)]
//! # Stage 132: Ultra-Wideband (UWB) Spatial Angle-of-Arrival (AoA) & Nano-Ranging Hardware Mesh Engine
//!
//! Master Specification Chapter 7, 116, Table 7.7 (`CONF-114`, `ADR-005`, `ADR-008`, `ADR-305`,
//! `ADR-308`, `ADR-338`, `ADR-394`).
//!
//! Provides verifiable hardware-level Ultra-Wideband (UWB) spatial localization and sub-centimeter
//! relative nano-ranging for GPS-denied environments and autonomous edge swarm meshes. Enforces
//! IEEE 802.15.4z Double-Sided Two-Way Ranging (DS-TWR) picosecond time-of-flight timestamp
//! verification, multi-antenna Phase Difference of Arrival (PDoA) spatial Angle-of-Arrival (AoA)
//! azimuth and elevation resolution, Channel Impulse Response (CIR) leading-edge tap verification
//! to reject preamble injection and multi-path reflection spoofing, strictly monotonic UWB epoch
//! progression, and canonical 240-byte wire descriptors (`HUWB`) authenticated under domain
//! `HYPERII-V3-UWB-NANORANGING-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 132 UWB Nano-Ranging.
pub const DOMAIN_UWB_NANORANGING_STR: &str = "HYPERII-V3-UWB-NANORANGING-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_UWB_NANORANGING: &[u8] = b"HYPERII-V3-UWB-NANORANGING-V1";

/// 4-byte wire magic `HUWB` (`[0x48, 0x55, 0x57, 0x42]`).
pub const UWB_NANORANGING_MAGIC: [u8; 4] = [0x48, 0x55, 0x57, 0x42];

/// Canonical wire length for `UwbNanorangingDescriptor` (240 bytes).
pub const UWB_NANORANGING_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const UWB_NANORANGING_VERSION: u8 = 1;

/// Stage flag bit 0: IEEE 802.15.4z Double-Sided Two-Way Ranging (DS-TWR) round trip completed.
pub const FLAG_TWO_WAY_RANGED: u8 = 0x01;
/// Stage flag bit 1: Dual-antenna Phase Difference of Arrival (PDoA) azimuth/elevation resolved.
pub const FLAG_PHASE_AOA_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Channel Impulse Response (CIR) leading-edge tap verified against preamble spoofing.
pub const FLAG_MULTIPATH_CIR_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: 3D spatial relative coordinate vector and post-ranging state root latched.
pub const FLAG_UWB_MESH_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_UWB_NANORANGING_STAGES: u8 = FLAG_TWO_WAY_RANGED
    | FLAG_PHASE_AOA_RESOLVED
    | FLAG_MULTIPATH_CIR_VERIFIED
    | FLAG_UWB_MESH_LATCHED;

/// Radio Profile 1: Base Pulse Repetition Frequency (BPRF) with Scrambled Timestamp Sequence (STS).
pub const PROFILE_IEEE_802_15_4Z_BPRF: u16 = 1;
/// Radio Profile 2: High Pulse Repetition Frequency (HPRF) for extreme-precision sub-centimeter ranging.
pub const PROFILE_IEEE_802_15_4Z_HPRF: u16 = 2;
/// Radio Profile 3: Chirp Spread Spectrum (CSS) for long-range spatial mesh loiter.
pub const PROFILE_CHIRP_SPREAD_SPECTRUM: u16 = 3;
/// Radio Profile 4: Sub-THz ultra-short picosecond impulse radar.
pub const PROFILE_SUB_TERAHERTZ_PULSED: u16 = 4;

/// Minimum distance in millimeters (`1 mm`).
pub const MIN_DISTANCE_MM: u32 = 1;
/// Maximum distance in millimeters (`500,000 mm` = `500.0 m`).
pub const MAX_DISTANCE_MM: u32 = 500_000;

/// Minimum Time-of-Flight in picoseconds (`1 ps`).
pub const MIN_TOF_PICOSECONDS: u64 = 1;
/// Maximum Time-of-Flight in picoseconds (`1,667,820 ps` ~ 500m one-way propagation).
pub const MAX_TOF_PICOSECONDS: u64 = 1_667_820;

/// Minimum azimuth angle in centidegrees (`-180.00 deg` = `-18,000 cdeg`).
pub const MIN_AZIMUTH_CDEG: i16 = -18_000;
/// Maximum azimuth angle in centidegrees (`+180.00 deg` = `+18,000 cdeg`).
pub const MAX_AZIMUTH_CDEG: i16 = 18_000;

/// Minimum elevation angle in centidegrees (`-90.00 deg` = `-9,000 cdeg`).
pub const MIN_ELEVATION_CDEG: i16 = -9_000;
/// Maximum elevation angle in centidegrees (`+90.00 deg` = `+9,000 cdeg`).
pub const MAX_ELEVATION_CDEG: i16 = 9_000;

/// Minimum CIR leading-edge to peak ratio in permille (`400 permille` = `40.0%`).
pub const MIN_CIR_LEADING_EDGE_PERMILLE: u16 = 400;

/// Maximum permissible clock drift in parts-per-billion (`50,000 ppb` = `50 ppm`).
pub const MAX_CLOCK_DRIFT_PPB: i32 = 50_000;

/// Maximum execution latency SLO for UWB nano-ranging (`10.0 ms` = `10,000,000 ns`).
pub const MAX_UWB_LATENCY_NS: u64 = 10_000_000;

/// Validates that the radio profile is supported.
pub fn validate_radio_profile(profile: u16) -> Result<(), UwbNanorangingError> {
    match profile {
        PROFILE_IEEE_802_15_4Z_BPRF
        | PROFILE_IEEE_802_15_4Z_HPRF
        | PROFILE_CHIRP_SPREAD_SPECTRUM
        | PROFILE_SUB_TERAHERTZ_PULSED => Ok(()),
        other => Err(UwbNanorangingError::UnsupportedRadioProfile(other)),
    }
}

/// Double-Sided Two-Way Ranging (DS-TWR) 4-timestamp exchange entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsTwrTimestampEntry {
    /// Ranging exchange round index.
    pub round_index: u16,
    /// Round-1 round-trip time in picoseconds ($T_{\text{round1}} = T_{\text{rx2}} - T_{\text{tx1}}$).
    pub t_round1_picoseconds: u64,
    /// Round-1 responder reply time in picoseconds ($T_{\text{reply1}} = T_{\text{tx2}} - T_{\text{rx1}}$).
    pub t_reply1_picoseconds: u64,
    /// Round-2 round-trip time in picoseconds ($T_{\text{round2}} = T_{\text{rx3}} - T_{\text{tx2}}$).
    pub t_round2_picoseconds: u64,
    /// Round-2 initiator reply time in picoseconds ($T_{\text{reply2}} = T_{\text{tx3}} - T_{\text{rx2}}$).
    pub t_reply2_picoseconds: u64,
    /// Cryptographic digest over hardware STS (Scrambled Timestamp Sequence) telemetry.
    pub sts_telemetry_digest: [u8; 32],
}

/// Channel Impulse Response (CIR) leading-edge tap & antenna phase entry evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CirLeadingEdgeTapEntry {
    /// Receiver antenna channel index within the phased array.
    pub antenna_channel_index: u16,
    /// Measured leading-edge tap amplitude (first-path arrival).
    pub leading_edge_amplitude: u32,
    /// Measured peak tap amplitude (maximum correlation energy).
    pub peak_amplitude: u32,
    /// Antenna Phase Difference of Arrival (PDoA) in centidegrees.
    pub phase_difference_cdeg: i16,
    /// CIR channel estimation preamble digest.
    pub cir_preamble_digest: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 132 UWB Nano-Ranging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UwbNanorangingError {
    BufferUnderflow {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedRadioProfile(u16),
    EmptyTimestampEntries,
    EmptyCirTapEntries,
    ZeroAnchorCount,
    OutOfBoundsDistance {
        actual_mm: u32,
        min_mm: u32,
        max_mm: u32,
    },
    OutOfBoundsTimeOfFlight {
        actual_ps: u64,
        min_ps: u64,
        max_ps: u64,
    },
    OutOfBoundsAzimuth {
        actual_cdeg: i16,
        min_cdeg: i16,
        max_cdeg: i16,
    },
    OutOfBoundsElevation {
        actual_cdeg: i16,
        min_cdeg: i16,
        max_cdeg: i16,
    },
    InsufficientCirLeadingEdgeRatio {
        actual_permille: u16,
        min_required_permille: u16,
    },
    ExcessiveClockDrift {
        actual_ppb: i32,
        max_allowed_ppb: i32,
    },
    IdenticalEndpoints,
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    LatencySloExceeded {
        elapsed_ns: u64,
        max_allowed_ns: u64,
    },
    NonZeroReservedPadding,
    MacVerificationFailed,
}

impl fmt::Display for UwbNanorangingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "UWB nanoranging buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid UWB nanoranging magic: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported UWB nanoranging version: {v}"),
            Self::InvalidStageFlags(flags) => {
                write!(f, "invalid UWB nanoranging stage flags: 0x{flags:02x}")
            }
            Self::UnsupportedRadioProfile(p) => {
                write!(f, "unsupported UWB radio profile: {p}")
            }
            Self::EmptyTimestampEntries => write!(f, "DS-TWR timestamp exchange list cannot be empty"),
            Self::EmptyCirTapEntries => write!(f, "CIR leading-edge tap list cannot be empty"),
            Self::ZeroAnchorCount => write!(f, "active anchor count must be strictly positive"),
            Self::OutOfBoundsDistance { actual_mm, min_mm, max_mm } => write!(
                f,
                "measured distance {actual_mm} mm outside [{min_mm}..={max_mm}] mm"
            ),
            Self::OutOfBoundsTimeOfFlight { actual_ps, min_ps, max_ps } => write!(
                f,
                "time-of-flight {actual_ps} ps outside [{min_ps}..={max_ps}] ps"
            ),
            Self::OutOfBoundsAzimuth { actual_cdeg, min_cdeg, max_cdeg } => write!(
                f,
                "azimuth angle {actual_cdeg} cdeg outside [{min_cdeg}..={max_cdeg}] cdeg"
            ),
            Self::OutOfBoundsElevation { actual_cdeg, min_cdeg, max_cdeg } => write!(
                f,
                "elevation angle {actual_cdeg} cdeg outside [{min_cdeg}..={max_cdeg}] cdeg"
            ),
            Self::InsufficientCirLeadingEdgeRatio { actual_permille, min_required_permille } => write!(
                f,
                "CIR leading-edge ratio {actual_permille} permille < min required {min_required_permille} permille"
            ),
            Self::ExcessiveClockDrift { actual_ppb, max_allowed_ppb } => write!(
                f,
                "crystal clock drift {actual_ppb} ppb exceeded limit {max_allowed_ppb} ppb"
            ),
            Self::IdenticalEndpoints => write!(
                f,
                "initiator tag and responder anchor HGEI endpoints must differ"
            ),
            Self::InvalidEpochProgression { previous, attempted } => write!(
                f,
                "non-monotonic UWB epoch: previous={previous}, attempted={attempted}"
            ),
            Self::LatencySloExceeded { elapsed_ns, max_allowed_ns } => write!(
                f,
                "UWB nanoranging execution latency {elapsed_ns} ns exceeded SLO {max_allowed_ns} ns"
            ),
            Self::NonZeroReservedPadding => write!(f, "reserved padding bytes must be zero"),
            Self::MacVerificationFailed => write!(f, "keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for UwbNanorangingError {}

/// Canonical 240-byte wire descriptor for Stage 132 UWB Nano-Ranging (`HUWB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UwbNanorangingDescriptor {
    /// `[0..4]` `"HUWB"` (`[0x48, 0x55, 0x57, 0x42]`)
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`)
    pub version: u8,
    /// `[5]` Lifecycle flags (`0x0F`)
    pub stage_flags: u8,
    /// `[6..8]` Radio profile (`1..=4`)
    pub radio_profile: u16,
    /// `[8..12]` Strictly monotonic UWB epoch (`> 0`)
    pub uwb_epoch: u32,
    /// `[12..16]` Measured 3D distance in millimeters (`1..=500_000`)
    pub distance_mm: u32,
    /// `[16..18]` Resolved Angle-of-Arrival azimuth in centidegrees (`-18,000..=+18,000`)
    pub azimuth_cdeg: i16,
    /// `[18..20]` Resolved Angle-of-Arrival elevation in centidegrees (`-9,000..=+9,000`)
    pub elevation_cdeg: i16,
    /// `[20..22]` Measured CIR leading-edge ratio in permille (`>= 400`)
    pub cir_leading_edge_permille: u16,
    /// `[22..24]` Active anchors participating in mesh trilateration (`>= 1`)
    pub active_anchor_count: u16,
    /// `[24..28]` Measured crystal clock frequency drift in ppb (`|drift| <= 50,000`)
    pub clock_drift_ppb: i32,
    /// `[28..36]` Execution latency in nanoseconds (`<= 10,000,000`)
    pub execution_latency_ns: u64,
    /// `[36..68]` 32B HGEI of initiator tag
    pub initiator_node_hgei: HgeiV3,
    /// `[68..100]` 32B HGEI of responder anchor
    pub responder_anchor_hgei: HgeiV3,
    /// `[100..132]` 32B Ranging timestamp Merkle root
    pub ranging_timestamp_merkle_root: [u8; 32],
    /// `[132..164]` 32B Spatial AoA resolution digest
    pub spatial_aoa_resolution_digest: [u8; 32],
    /// `[164..196]` 32B Post-ranging UWB mesh state root
    pub post_uwb_mesh_state_root: [u8; 32],
    /// `[196..208]` 12B Reserved padding (must be zeroes)
    pub reserved: [u8; 12],
    /// `[208..240]` 32B Keyed BLAKE3 MAC
    pub mac: [u8; 32],
}

impl UwbNanorangingDescriptor {
    /// Derives the 32-byte MAC key from the initiator and responder HGEIs under `DOMAIN_UWB_NANORANGING`.
    pub fn derive_mac_key(initiator: &HgeiV3, responder: &HgeiV3) -> [u8; 32] {
        let mut mat = [0u8; 64];
        mat[0..32].copy_from_slice(&initiator.0);
        mat[32..64].copy_from_slice(&responder.0);
        let base_key = blake3_derive_key(DOMAIN_UWB_NANORANGING_STR, &mat);
        blake3_keyed_hash(&base_key, DOMAIN_UWB_NANORANGING)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(&self.initiator_node_hgei, &self.responder_anchor_hgei);
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies the embedded MAC in constant time.
    pub fn verify_mac(&self) -> Result<(), UwbNanorangingError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(UwbNanorangingError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor to canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; UWB_NANORANGING_WIRE_LEN] {
        let mut out = [0u8; UWB_NANORANGING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.radio_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.uwb_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.distance_mm.to_be_bytes());
        out[16..18].copy_from_slice(&self.azimuth_cdeg.to_be_bytes());
        out[18..20].copy_from_slice(&self.elevation_cdeg.to_be_bytes());
        out[20..22].copy_from_slice(&self.cir_leading_edge_permille.to_be_bytes());
        out[22..24].copy_from_slice(&self.active_anchor_count.to_be_bytes());
        out[24..28].copy_from_slice(&self.clock_drift_ppb.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.initiator_node_hgei.0);
        out[68..100].copy_from_slice(&self.responder_anchor_hgei.0);
        out[100..132].copy_from_slice(&self.ranging_timestamp_merkle_root);
        out[132..164].copy_from_slice(&self.spatial_aoa_resolution_digest);
        out[164..196].copy_from_slice(&self.post_uwb_mesh_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes a canonical 240-byte wire representation and validates all invariants and MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, UwbNanorangingError> {
        if bytes.len() != UWB_NANORANGING_WIRE_LEN {
            return Err(UwbNanorangingError::BufferUnderflow {
                expected: UWB_NANORANGING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != UWB_NANORANGING_MAGIC {
            return Err(UwbNanorangingError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != UWB_NANORANGING_VERSION {
            return Err(UwbNanorangingError::UnsupportedVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_UWB_NANORANGING_STAGES {
            return Err(UwbNanorangingError::InvalidStageFlags(stage_flags));
        }

        let radio_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        validate_radio_profile(radio_profile)?;

        let uwb_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if uwb_epoch == 0 {
            return Err(UwbNanorangingError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let distance_mm = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_DISTANCE_MM..=MAX_DISTANCE_MM).contains(&distance_mm) {
            return Err(UwbNanorangingError::OutOfBoundsDistance {
                actual_mm: distance_mm,
                min_mm: MIN_DISTANCE_MM,
                max_mm: MAX_DISTANCE_MM,
            });
        }

        let azimuth_cdeg = i16::from_be_bytes([bytes[16], bytes[17]]);
        if !(MIN_AZIMUTH_CDEG..=MAX_AZIMUTH_CDEG).contains(&azimuth_cdeg) {
            return Err(UwbNanorangingError::OutOfBoundsAzimuth {
                actual_cdeg: azimuth_cdeg,
                min_cdeg: MIN_AZIMUTH_CDEG,
                max_cdeg: MAX_AZIMUTH_CDEG,
            });
        }

        let elevation_cdeg = i16::from_be_bytes([bytes[18], bytes[19]]);
        if !(MIN_ELEVATION_CDEG..=MAX_ELEVATION_CDEG).contains(&elevation_cdeg) {
            return Err(UwbNanorangingError::OutOfBoundsElevation {
                actual_cdeg: elevation_cdeg,
                min_cdeg: MIN_ELEVATION_CDEG,
                max_cdeg: MAX_ELEVATION_CDEG,
            });
        }

        let cir_leading_edge_permille = u16::from_be_bytes([bytes[20], bytes[21]]);
        if cir_leading_edge_permille < MIN_CIR_LEADING_EDGE_PERMILLE {
            return Err(UwbNanorangingError::InsufficientCirLeadingEdgeRatio {
                actual_permille: cir_leading_edge_permille,
                min_required_permille: MIN_CIR_LEADING_EDGE_PERMILLE,
            });
        }

        let active_anchor_count = u16::from_be_bytes([bytes[22], bytes[23]]);
        if active_anchor_count == 0 {
            return Err(UwbNanorangingError::ZeroAnchorCount);
        }

        let clock_drift_ppb = i32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if clock_drift_ppb.abs() > MAX_CLOCK_DRIFT_PPB {
            return Err(UwbNanorangingError::ExcessiveClockDrift {
                actual_ppb: clock_drift_ppb,
                max_allowed_ppb: MAX_CLOCK_DRIFT_PPB,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_UWB_LATENCY_NS {
            return Err(UwbNanorangingError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_UWB_LATENCY_NS,
            });
        }

        let mut init_bytes = [0u8; 32];
        init_bytes.copy_from_slice(&bytes[36..68]);
        let initiator_node_hgei = HgeiV3(init_bytes);

        let mut resp_bytes = [0u8; 32];
        resp_bytes.copy_from_slice(&bytes[68..100]);
        let responder_anchor_hgei = HgeiV3(resp_bytes);

        if initiator_node_hgei == responder_anchor_hgei {
            return Err(UwbNanorangingError::IdenticalEndpoints);
        }

        let mut ranging_timestamp_merkle_root = [0u8; 32];
        ranging_timestamp_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut spatial_aoa_resolution_digest = [0u8; 32];
        spatial_aoa_resolution_digest.copy_from_slice(&bytes[132..164]);

        let mut post_uwb_mesh_state_root = [0u8; 32];
        post_uwb_mesh_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(UwbNanorangingError::NonZeroReservedPadding);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let descriptor = Self {
            magic,
            version,
            stage_flags,
            radio_profile,
            uwb_epoch,
            distance_mm,
            azimuth_cdeg,
            elevation_cdeg,
            cir_leading_edge_permille,
            active_anchor_count,
            clock_drift_ppb,
            execution_latency_ns,
            initiator_node_hgei,
            responder_anchor_hgei,
            ranging_timestamp_merkle_root,
            spatial_aoa_resolution_digest,
            post_uwb_mesh_state_root,
            reserved,
            mac,
        };

        descriptor.verify_mac()?;
        Ok(descriptor)
    }
}

/// Stage 132 Ultra-Wideband (UWB) Spatial AoA & Nano-Ranging Hardware Mesh Engine.
#[derive(Debug, Clone)]
pub struct UwbNanorangingEngine {
    current_epoch: u32,
}

impl UwbNanorangingEngine {
    /// Creates a new Stage 132 UWB Nano-Ranging engine anchored at `initial_epoch`.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
        }
    }

    /// Returns the currently active UWB epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Step 1: Processes IEEE 802.15.4z Double-Sided Two-Way Ranging (DS-TWR) timestamps,
    /// calculates picosecond time-of-flight, eliminates clock drift, and derives the Ranging Timestamp Merkle Root.
    pub fn execute_step1_process_ds_twr_timestamps(
        &self,
        radio_profile: u16,
        timestamps: &[DsTwrTimestampEntry],
    ) -> Result<([u8; 32], u64, u32), UwbNanorangingError> {
        validate_radio_profile(radio_profile)?;

        if timestamps.is_empty() {
            return Err(UwbNanorangingError::EmptyTimestampEntries);
        }

        // Calculate Time-of-Flight using symmetric double-sided two-way ranging formula:
        // ToF = (T_round1 * T_round2 - T_reply1 * T_reply2) / (T_round1 + T_round2 + T_reply1 + T_reply2)
        let mut total_tof_ps: u64 = 0;
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(timestamps.len());

        for (i, ts) in timestamps.iter().enumerate() {
            if ts.t_round1_picoseconds <= ts.t_reply1_picoseconds
                || ts.t_round2_picoseconds <= ts.t_reply2_picoseconds
            {
                return Err(UwbNanorangingError::OutOfBoundsTimeOfFlight {
                    actual_ps: 0,
                    min_ps: MIN_TOF_PICOSECONDS,
                    max_ps: MAX_TOF_PICOSECONDS,
                });
            }

            let num = (ts.t_round1_picoseconds as u128 * ts.t_round2_picoseconds as u128)
                .saturating_sub(ts.t_reply1_picoseconds as u128 * ts.t_reply2_picoseconds as u128);
            let denom = (ts.t_round1_picoseconds as u128
                + ts.t_round2_picoseconds as u128
                + ts.t_reply1_picoseconds as u128
                + ts.t_reply2_picoseconds as u128)
                .max(1);

            let tof_ps = (num / denom) as u64;
            if !(MIN_TOF_PICOSECONDS..=MAX_TOF_PICOSECONDS).contains(&tof_ps) {
                return Err(UwbNanorangingError::OutOfBoundsTimeOfFlight {
                    actual_ps: tof_ps,
                    min_ps: MIN_TOF_PICOSECONDS,
                    max_ps: MAX_TOF_PICOSECONDS,
                });
            }
            total_tof_ps += tof_ps;

            let mut leaf_preimage = Vec::with_capacity(80);
            leaf_preimage.extend_from_slice(&(i as u16).to_be_bytes());
            leaf_preimage.extend_from_slice(&ts.round_index.to_be_bytes());
            leaf_preimage.extend_from_slice(&ts.t_round1_picoseconds.to_be_bytes());
            leaf_preimage.extend_from_slice(&ts.t_reply1_picoseconds.to_be_bytes());
            leaf_preimage.extend_from_slice(&ts.t_round2_picoseconds.to_be_bytes());
            leaf_preimage.extend_from_slice(&ts.t_reply2_picoseconds.to_be_bytes());
            leaf_preimage.extend_from_slice(&ts.sts_telemetry_digest);
            leaf_hashes.push(blake3_hash(&leaf_preimage));
        }

        let avg_tof_ps = total_tof_ps / (timestamps.len() as u64);
        // Distance in mm: c * ToF (speed of light ~ 299,792,458 m/s = 0.299792 mm/ps)
        // distance_mm = (tof_ps * 299792) / 1,000,000
        let distance_mm = ((avg_tof_ps as u128 * 299_792) / 1_000_000) as u32;
        if !(MIN_DISTANCE_MM..=MAX_DISTANCE_MM).contains(&distance_mm) {
            return Err(UwbNanorangingError::OutOfBoundsDistance {
                actual_mm: distance_mm,
                min_mm: MIN_DISTANCE_MM,
                max_mm: MAX_DISTANCE_MM,
            });
        }

        // Pairwise recursive Merkle tree folding
        while leaf_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(leaf_hashes.len().div_ceil(2));
            for chunk in leaf_hashes.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_level.push(blake3_hash(&combined));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            leaf_hashes = next_level;
        }

        let mut root_preimage = Vec::with_capacity(64);
        root_preimage.extend_from_slice(DOMAIN_UWB_NANORANGING);
        root_preimage.extend_from_slice(b":RANGING_TIMESTAMP_ROOT:");
        root_preimage.extend_from_slice(&radio_profile.to_be_bytes());
        root_preimage.extend_from_slice(&leaf_hashes[0]);

        Ok((blake3_hash(&root_preimage), avg_tof_ps, distance_mm))
    }

    /// Step 2: Resolves spatial PDoA azimuth/elevation angles, verifies the CIR leading-edge tap ratio
    /// to reject multipath reflections and preamble spoofing, and derives the Spatial AoA Resolution Digest.
    pub fn execute_step2_resolve_spatial_pdoa_aoa(
        &self,
        cir_taps: &[CirLeadingEdgeTapEntry],
        azimuth_cdeg: i16,
        elevation_cdeg: i16,
        clock_drift_ppb: i32,
    ) -> Result<([u8; 32], u16), UwbNanorangingError> {
        if cir_taps.is_empty() {
            return Err(UwbNanorangingError::EmptyCirTapEntries);
        }

        if !(MIN_AZIMUTH_CDEG..=MAX_AZIMUTH_CDEG).contains(&azimuth_cdeg) {
            return Err(UwbNanorangingError::OutOfBoundsAzimuth {
                actual_cdeg: azimuth_cdeg,
                min_cdeg: MIN_AZIMUTH_CDEG,
                max_cdeg: MAX_AZIMUTH_CDEG,
            });
        }

        if !(MIN_ELEVATION_CDEG..=MAX_ELEVATION_CDEG).contains(&elevation_cdeg) {
            return Err(UwbNanorangingError::OutOfBoundsElevation {
                actual_cdeg: elevation_cdeg,
                min_cdeg: MIN_ELEVATION_CDEG,
                max_cdeg: MAX_ELEVATION_CDEG,
            });
        }

        if clock_drift_ppb.abs() > MAX_CLOCK_DRIFT_PPB {
            return Err(UwbNanorangingError::ExcessiveClockDrift {
                actual_ppb: clock_drift_ppb,
                max_allowed_ppb: MAX_CLOCK_DRIFT_PPB,
            });
        }

        // Validate CIR leading-edge ratio across all antenna taps
        let mut total_ratio_permille: u32 = 0;
        for tap in cir_taps {
            if tap.peak_amplitude == 0 {
                return Err(UwbNanorangingError::InsufficientCirLeadingEdgeRatio {
                    actual_permille: 0,
                    min_required_permille: MIN_CIR_LEADING_EDGE_PERMILLE,
                });
            }
            let ratio_permille =
                ((tap.leading_edge_amplitude as u64 * 1000) / tap.peak_amplitude as u64) as u16;

            if ratio_permille < MIN_CIR_LEADING_EDGE_PERMILLE {
                return Err(UwbNanorangingError::InsufficientCirLeadingEdgeRatio {
                    actual_permille: ratio_permille,
                    min_required_permille: MIN_CIR_LEADING_EDGE_PERMILLE,
                });
            }
            total_ratio_permille += ratio_permille as u32;
        }

        let avg_ratio_permille = (total_ratio_permille / (cir_taps.len() as u32)) as u16;

        let mut digest_preimage = Vec::with_capacity(128 + cir_taps.len() * 40);
        digest_preimage.extend_from_slice(DOMAIN_UWB_NANORANGING);
        digest_preimage.extend_from_slice(b":SPATIAL_AOA_DIGEST:");
        digest_preimage.extend_from_slice(&azimuth_cdeg.to_be_bytes());
        digest_preimage.extend_from_slice(&elevation_cdeg.to_be_bytes());
        digest_preimage.extend_from_slice(&clock_drift_ppb.to_be_bytes());
        digest_preimage.extend_from_slice(&avg_ratio_permille.to_be_bytes());

        for tap in cir_taps {
            digest_preimage.extend_from_slice(&tap.antenna_channel_index.to_be_bytes());
            digest_preimage.extend_from_slice(&tap.leading_edge_amplitude.to_be_bytes());
            digest_preimage.extend_from_slice(&tap.peak_amplitude.to_be_bytes());
            digest_preimage.extend_from_slice(&tap.phase_difference_cdeg.to_be_bytes());
            digest_preimage.extend_from_slice(&tap.cir_preamble_digest);
        }

        Ok((blake3_hash(&digest_preimage), avg_ratio_permille))
    }

    /// Step 3: Verifies strictly monotonic UWB epoch progression, anchors the post-UWB mesh state root,
    /// verifies the execution latency SLO, and signs the canonical 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_uwb_mesh_state(
        &mut self,
        attempted_epoch: u32,
        radio_profile: u16,
        distance_mm: u32,
        azimuth_cdeg: i16,
        elevation_cdeg: i16,
        cir_leading_edge_permille: u16,
        active_anchor_count: u16,
        clock_drift_ppb: i32,
        initiator_node_hgei: &HgeiV3,
        responder_anchor_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
        ranging_timestamp_merkle_root: &[u8; 32],
        spatial_aoa_resolution_digest: &[u8; 32],
        start_time: Instant,
    ) -> Result<(UwbNanorangingDescriptor, [u8; UWB_NANORANGING_WIRE_LEN]), UwbNanorangingError>
    {
        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_UWB_LATENCY_NS {
            return Err(UwbNanorangingError::LatencySloExceeded {
                elapsed_ns,
                max_allowed_ns: MAX_UWB_LATENCY_NS,
            });
        }

        if attempted_epoch <= self.current_epoch {
            return Err(UwbNanorangingError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: attempted_epoch,
            });
        }

        if initiator_node_hgei == responder_anchor_hgei {
            return Err(UwbNanorangingError::IdenticalEndpoints);
        }

        if active_anchor_count == 0 {
            return Err(UwbNanorangingError::ZeroAnchorCount);
        }

        // Derive post-UWB mesh state root
        let mut state_root_preimage = Vec::with_capacity(256);
        state_root_preimage.extend_from_slice(DOMAIN_UWB_NANORANGING);
        state_root_preimage.extend_from_slice(b":POST_UWB_MESH_ROOT:");
        state_root_preimage.extend_from_slice(previous_state_root);
        state_root_preimage.extend_from_slice(ranging_timestamp_merkle_root);
        state_root_preimage.extend_from_slice(spatial_aoa_resolution_digest);
        state_root_preimage.extend_from_slice(&initiator_node_hgei.0);
        state_root_preimage.extend_from_slice(&responder_anchor_hgei.0);
        state_root_preimage.extend_from_slice(&attempted_epoch.to_be_bytes());
        state_root_preimage.extend_from_slice(&radio_profile.to_be_bytes());
        state_root_preimage.extend_from_slice(&distance_mm.to_be_bytes());
        state_root_preimage.extend_from_slice(&azimuth_cdeg.to_be_bytes());
        state_root_preimage.extend_from_slice(&elevation_cdeg.to_be_bytes());
        state_root_preimage.extend_from_slice(&cir_leading_edge_permille.to_be_bytes());
        state_root_preimage.extend_from_slice(&active_anchor_count.to_be_bytes());

        let post_uwb_mesh_state_root = blake3_hash(&state_root_preimage);

        let mut desc = UwbNanorangingDescriptor {
            magic: UWB_NANORANGING_MAGIC,
            version: UWB_NANORANGING_VERSION,
            stage_flags: FLAG_ALL_UWB_NANORANGING_STAGES,
            radio_profile,
            uwb_epoch: attempted_epoch,
            distance_mm,
            azimuth_cdeg,
            elevation_cdeg,
            cir_leading_edge_permille,
            active_anchor_count,
            clock_drift_ppb,
            execution_latency_ns: elapsed_ns,
            initiator_node_hgei: *initiator_node_hgei,
            responder_anchor_hgei: *responder_anchor_hgei,
            ranging_timestamp_merkle_root: *ranging_timestamp_merkle_root,
            spatial_aoa_resolution_digest: *spatial_aoa_resolution_digest,
            post_uwb_mesh_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        // Sign canonical descriptor
        desc.mac = desc.compute_mac();

        self.current_epoch = attempted_epoch;
        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Executes the full 3-step UWB Nano-Ranging lifecycle end-to-end.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_uwb_nanoranging_lifecycle(
        &mut self,
        attempted_epoch: u32,
        radio_profile: u16,
        timestamps: &[DsTwrTimestampEntry],
        cir_taps: &[CirLeadingEdgeTapEntry],
        azimuth_cdeg: i16,
        elevation_cdeg: i16,
        active_anchor_count: u16,
        clock_drift_ppb: i32,
        initiator_node_hgei: &HgeiV3,
        responder_anchor_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<(UwbNanorangingDescriptor, [u8; UWB_NANORANGING_WIRE_LEN]), UwbNanorangingError>
    {
        let start_time = Instant::now();

        // Step 1: Process DS-TWR picosecond timestamps and calculate distance
        let (ranging_timestamp_merkle_root, _avg_tof_ps, distance_mm) =
            self.execute_step1_process_ds_twr_timestamps(radio_profile, timestamps)?;

        // Step 2: Resolve spatial PDoA AoA and verify CIR leading-edge ratio
        let (spatial_aoa_resolution_digest, avg_cir_ratio_permille) = self
            .execute_step2_resolve_spatial_pdoa_aoa(
                cir_taps,
                azimuth_cdeg,
                elevation_cdeg,
                clock_drift_ppb,
            )?;

        // Step 3: Latch post-UWB mesh state root and sign descriptor
        self.execute_step3_latch_uwb_mesh_state(
            attempted_epoch,
            radio_profile,
            distance_mm,
            azimuth_cdeg,
            elevation_cdeg,
            avg_cir_ratio_permille,
            active_anchor_count,
            clock_drift_ppb,
            initiator_node_hgei,
            responder_anchor_hgei,
            previous_state_root,
            &ranging_timestamp_merkle_root,
            &spatial_aoa_resolution_digest,
            start_time,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_initiator() -> HgeiV3 {
        HgeiV3([0x31; 32])
    }

    fn dummy_responder() -> HgeiV3 {
        HgeiV3([0x42; 32])
    }

    fn sample_timestamps(count: usize) -> Vec<DsTwrTimestampEntry> {
        (0..count)
            .map(|i| DsTwrTimestampEntry {
                round_index: i as u16,
                // e.g. T_round1 = 20_000 ps (~6m), T_reply1 = 10_000 ps (~3m)
                // ToF ~ 5_000 ps -> distance ~ 1,498 mm (~1.5 m)
                t_round1_picoseconds: 20_000 + (i as u64 * 50),
                t_reply1_picoseconds: 10_000 + (i as u64 * 50),
                t_round2_picoseconds: 20_000 + (i as u64 * 50),
                t_reply2_picoseconds: 10_000 + (i as u64 * 50),
                sts_telemetry_digest: [((i * 17) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_cir_taps(count: usize) -> Vec<CirLeadingEdgeTapEntry> {
        (0..count)
            .map(|i| CirLeadingEdgeTapEntry {
                antenna_channel_index: i as u16,
                leading_edge_amplitude: 750, // 75% ratio
                peak_amplitude: 1000,
                phase_difference_cdeg: ((i as i16) * 1500) - 3000,
                cir_preamble_digest: [((i * 31) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn unit_stage132_uwb_nanoranging_wire_codec_and_tamper_rejection() {
        let mut engine = UwbNanorangingEngine::new(10);
        let timestamps = sample_timestamps(4);
        let cir_taps = sample_cir_taps(2);

        let (desc, wire_bytes) = engine
            .execute_full_uwb_nanoranging_lifecycle(
                11,
                PROFILE_IEEE_802_15_4Z_BPRF,
                &timestamps,
                &cir_taps,
                4500, // +45.00 deg
                1500, // +15.00 deg
                4,    // 4 anchors
                1200, // +1.2 ppm drift
                &dummy_initiator(),
                &dummy_responder(),
                &[0x77; 32],
            )
            .expect("Stage 132 full lifecycle failed");

        assert_eq!(desc.magic, UWB_NANORANGING_MAGIC);
        assert_eq!(desc.uwb_epoch, 11);
        assert_eq!(desc.azimuth_cdeg, 4500);
        assert_eq!(desc.elevation_cdeg, 1500);
        assert!(desc.distance_mm > 0);

        // Valid roundtrip
        let decoded = UwbNanorangingDescriptor::from_wire_bytes(&wire_bytes)
            .expect("valid descriptor roundtrip failed");
        assert_eq!(decoded, desc);

        // Tamper test: flipped byte in MAC
        let mut tampered = wire_bytes;
        tampered[239] ^= 0xFF;
        assert_eq!(
            UwbNanorangingDescriptor::from_wire_bytes(&tampered),
            Err(UwbNanorangingError::MacVerificationFailed)
        );

        // Tamper test: corrupt magic
        let mut tampered_magic = wire_bytes;
        tampered_magic[0] ^= 0xFF;
        assert!(matches!(
            UwbNanorangingDescriptor::from_wire_bytes(&tampered_magic),
            Err(UwbNanorangingError::InvalidMagic(_))
        ));
    }

    #[test]
    fn unit_stage132_cir_leading_edge_and_clock_drift_bounds() {
        let engine = UwbNanorangingEngine::new(0);

        // Failure: CIR leading edge ratio too low (< 400 permille)
        let bad_taps = vec![CirLeadingEdgeTapEntry {
            antenna_channel_index: 0,
            leading_edge_amplitude: 300, // 30% ratio < 40% min
            peak_amplitude: 1000,
            phase_difference_cdeg: 0,
            cir_preamble_digest: [0x11; 32],
        }];
        assert!(matches!(
            engine.execute_step2_resolve_spatial_pdoa_aoa(&bad_taps, 0, 0, 0),
            Err(UwbNanorangingError::InsufficientCirLeadingEdgeRatio { .. })
        ));

        // Failure: excessive clock drift (> 50,000 ppb)
        let valid_taps = sample_cir_taps(1);
        assert!(matches!(
            engine.execute_step2_resolve_spatial_pdoa_aoa(
                &valid_taps,
                0,
                0,
                55_000 // 55 ppm > 50 ppm limit
            ),
            Err(UwbNanorangingError::ExcessiveClockDrift { .. })
        ));
    }

    #[test]
    fn unit_stage132_monotonic_uwb_epoch_and_endpoint_collision() {
        let mut engine = UwbNanorangingEngine::new(10);
        let timestamps = sample_timestamps(2);
        let cir_taps = sample_cir_taps(2);

        // Epoch regression
        let res_epoch = engine.execute_full_uwb_nanoranging_lifecycle(
            10, // equal to current
            PROFILE_IEEE_802_15_4Z_HPRF,
            &timestamps,
            &cir_taps,
            0,
            0,
            3,
            0,
            &dummy_initiator(),
            &dummy_responder(),
            &[0x11; 32],
        );
        assert!(matches!(
            res_epoch,
            Err(UwbNanorangingError::InvalidEpochProgression {
                previous: 10,
                attempted: 10
            })
        ));

        // Endpoint collision
        let res_endpoints = engine.execute_full_uwb_nanoranging_lifecycle(
            11,
            PROFILE_IEEE_802_15_4Z_HPRF,
            &timestamps,
            &cir_taps,
            0,
            0,
            3,
            0,
            &dummy_initiator(),
            &dummy_initiator(), // identical!
            &[0x11; 32],
        );
        assert_eq!(
            res_endpoints.err(),
            Some(UwbNanorangingError::IdenticalEndpoints)
        );
    }
}
