#![forbid(unsafe_code)]
//! # Stage 128: Autonomous Stratospheric HAPS & Tropospheric Scatter Non-Terrestrial Mesh Engine
//!
//! Implements Chapter 7, 47, Table 7.6 (`CONF-110`, `ADR-005`, `ADR-008`, `ADR-305`, `ADR-308`,
//! `ADR-324`, `ADR-338`, `ADR-352`, `ADR-390`) of the HyperII v3.0 Master Specification:
//! - **Stratospheric High-Altitude Platform Station (HAPS) Flight Envelope & Solar Reserve Control**
//!   enforcing station-keeping within the lower-stratospheric quasi-zero-wind layer
//!   ($17{,}000 \le \text{altitude\_m} \le 25{,}000\text{ m}$) and minimum regenerative solar-battery
//!   state-of-charge ($\ge 200\text{ permille}$ [$20.0\%$]).
//! - **Beyond-Line-of-Sight (BLOS) Tropospheric Scatter Quad-Diversity Maximal-Ratio Combining (MRC)**
//!   enforcing post-combining Signal-to-Noise Ratio ($\ge 120\text{ cB}$ [$12.0\text{ dB}$]) and
//!   Rayleigh/Rician multipath fading margin bounds ($\le 300\text{ cB}$ [$30.0\text{ dB}$]).
//! - **Monotonic Stratospheric Epoch Latching & Post-HAPS Mesh State Root Anchoring**.
//! - **Canonical 240-Byte Wire Descriptor (`StratosphericHapsDescriptor`, Magic `HHAP`)**
//!   authenticated via keyed BLAKE3 MAC under domain `HYPERII-V3-STRATOSPHERIC-HAPS-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 128 Stratospheric HAPS & Tropospheric Scatter Mesh.
pub const DOMAIN_STRATOSPHERIC_HAPS: &[u8] = b"HYPERII-V3-STRATOSPHERIC-HAPS-V1";

/// 4-byte wire magic `HHAP` (`[0x48, 0x48, 0x41, 0x50]`).
pub const STRATOSPHERIC_HAPS_MAGIC: [u8; 4] = [0x48, 0x48, 0x41, 0x50];

/// Canonical wire length for `StratosphericHapsDescriptor` (240 bytes).
pub const STRATOSPHERIC_HAPS_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const STRATOSPHERIC_HAPS_VERSION: u8 = 1;

/// Stage flag bit 0: Stratospheric station-keeping flight envelope & solar reserve verified.
pub const FLAG_STATION_ENVELOPE_VERIFIED: u8 = 0x01;
/// Stage flag bit 1: Troposcatter spatial/frequency diversity branches combined via MRC.
pub const FLAG_TROPOSCATTER_MRC_COMBINED: u8 = 0x02;
/// Stage flag bit 2: Multipath fading margin & BLOS SNR bounds verified.
pub const FLAG_FADING_BOUNDS_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: Post-HAPS non-terrestrial mesh state root latched.
pub const FLAG_HAPS_MESH_SETTLEMENT_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_STRATOSPHERIC_HAPS_STAGES: u8 = FLAG_STATION_ENVELOPE_VERIFIED
    | FLAG_TROPOSCATTER_MRC_COMBINED
    | FLAG_FADING_BOUNDS_VERIFIED
    | FLAG_HAPS_MESH_SETTLEMENT_LATCHED;

/// Platform 1: Fixed-Wing Solar-Electric Stratospheric Glider (Zephyr / Sunglider class).
pub const PLATFORM_SOLAR_STRATOSPHERIC_GLIDER: u16 = 1;
/// Platform 2: Superpressure Helium/Hydrogen Stratospheric Dirigible / Aerostat.
pub const PLATFORM_STRATOSPHERIC_SUPERPRESSURE_AEROSTAT: u16 = 2;
/// Platform 3: C/Ku-Band Beyond-Line-of-Sight (BLOS) Quad-Diversity Troposcatter Relay.
pub const PLATFORM_TROPOSCATTER_BLOS_QUAD_DIVERSITY: u16 = 3;
/// Platform 4: Multi-Layer Hybrid LEO Free-Space Optical + Stratospheric mmWave Mesh.
pub const PLATFORM_HYBRID_LEO_HAPS_OPTICAL_RF: u16 = 4;

/// Minimum stratospheric station-keeping altitude in meters (`17,000 m` = `17.0 km`).
pub const MIN_STRATOSPHERIC_ALTITUDE_M: u32 = 17_000;

/// Maximum stratospheric station-keeping altitude in meters (`25,000 m` = `25.0 km`).
pub const MAX_STRATOSPHERIC_ALTITUDE_M: u32 = 25_000;

/// Minimum regenerative solar-battery energy reserve in permille (`200` = `20.0%`).
pub const MIN_SOLAR_RESERVE_PERMILLE: u16 = 200;

/// Minimum Maximal-Ratio Combining (MRC) post-combining SNR in centibels (`120 cB` = `12.0 dB`).
pub const MIN_MRC_COMBINED_SNR_CB: u16 = 120;

/// Maximum Rayleigh/Rician troposcatter multipath fading margin in centibels (`300 cB` = `30.0 dB`).
pub const MAX_MULTIPATH_FADING_MARGIN_CB: u16 = 300;

/// Maximum execution latency SLO for stratospheric HAPS mesh routing (`10.0 ms` = `10,000,000 ns`).
pub const MAX_STRATOSPHERIC_HAPS_LATENCY_NS: u64 = 10_000_000;

/// Stratospheric HAPS flight-corridor waypoint & solar telemetry entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StratosphericWaypointEntry {
    /// Waypoint sequence index along the stratospheric loiter torus.
    pub waypoint_index: u32,
    /// Barometric/GPS altitude in meters ($17{,}000 \le \text{alt\_m} \le 25{,}000$).
    pub altitude_meters: u32,
    /// Regenerative Li-S / solid-state battery reserve in permille ($\ge 200$).
    pub solar_battery_reserve_permille: u16,
    /// BLAKE3 commitment over the 3D kinematic state vector & phased-array attitude quaternion.
    pub kinematic_ephemeris_digest: [u8; 32],
}

/// Beyond-Line-of-Sight (BLOS) troposcatter spatial/frequency diversity branch evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TroposcatterDiversityBranchEntry {
    /// Diversity branch index (e.g., `0..4` for 4x4 spatial-frequency quad diversity).
    pub branch_index: u16,
    /// Post-MRC branch Signal-to-Noise Ratio in centibels ($\ge 120\text{ cB}$ [$12.0\text{ dB}$]).
    pub branch_snr_cb: u16,
    /// Measured Rayleigh/Rician tropospheric scatter fading depth in centibels ($\le 300\text{ cB}$ [$30.0\text{ dB}$]).
    pub fading_margin_cb: u16,
    /// BLAKE3 digest over the adaptive equalizer tap weights & LDPC frame syndrome.
    pub equalizer_syndrome_digest: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 128 Stratospheric HAPS & Tropospheric Scatter Mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StratosphericHapsError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedPlatformArchitecture(u16),
    IdenticalEndpoints,
    EmptyStationWaypoints,
    OutOfBoundsStratosphericAltitude {
        actual_meters: u32,
        min_meters: u32,
        max_meters: u32,
    },
    InsufficientSolarBatteryReserve {
        actual_permille: u16,
        min_required_permille: u16,
    },
    EmptyDiversityBranches,
    InsufficientMrcCombinedSnr {
        actual_cb: u16,
        min_required_cb: u16,
    },
    ExcessiveMultipathFadingMargin {
        actual_cb: u16,
        max_allowed_cb: u16,
    },
    ZeroActiveBeamCells,
    ZeroBlosThroughput,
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

impl fmt::Display for StratosphericHapsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "invalid wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid magic bytes: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "invalid stage flags: 0x{fl:02x}"),
            Self::UnsupportedPlatformArchitecture(arch) => {
                write!(f, "unsupported stratospheric platform architecture: {arch}")
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "HAPS platform and BLOS ground terminal HGEIs must be distinct"
                )
            }
            Self::EmptyStationWaypoints => {
                write!(f, "stratospheric station waypoints slice cannot be empty")
            }
            Self::OutOfBoundsStratosphericAltitude {
                actual_meters,
                min_meters,
                max_meters,
            } => write!(
                f,
                "stratospheric altitude {actual_meters} m outside [{min_meters}..={max_meters}] m"
            ),
            Self::InsufficientSolarBatteryReserve {
                actual_permille,
                min_required_permille,
            } => write!(
                f,
                "solar battery reserve {actual_permille} permille < {min_required_permille} permille"
            ),
            Self::EmptyDiversityBranches => {
                write!(f, "troposcatter diversity branches slice cannot be empty")
            }
            Self::InsufficientMrcCombinedSnr {
                actual_cb,
                min_required_cb,
            } => write!(
                f,
                "MRC combined SNR {actual_cb} cB < minimum {min_required_cb} cB"
            ),
            Self::ExcessiveMultipathFadingMargin {
                actual_cb,
                max_allowed_cb,
            } => write!(
                f,
                "multipath fading margin {actual_cb} cB > maximum {max_allowed_cb} cB"
            ),
            Self::ZeroActiveBeamCells => write!(f, "active beam cells count must be non-zero"),
            Self::ZeroBlosThroughput => write!(f, "BLOS throughput must be non-zero Mbps"),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "non-monotonic stratospheric epoch: previous={previous}, attempted={attempted}"
            ),
            Self::LatencySloExceeded {
                elapsed_ns,
                max_allowed_ns,
            } => write!(
                f,
                "stratospheric HAPS latency {elapsed_ns} ns exceeded SLO {max_allowed_ns} ns"
            ),
            Self::NonZeroReservedPadding => write!(f, "reserved padding bytes must be zero"),
            Self::MacVerificationFailed => write!(f, "keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for StratosphericHapsError {}

/// Canonical 240-byte wire descriptor for Stage 128 Stratospheric HAPS & Troposcatter Mesh (`HHAP`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StratosphericHapsDescriptor {
    /// `[0..4]` `"HHAP"` (`[0x48, 0x48, 0x41, 0x50]`)
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`)
    pub version: u8,
    /// `[5]` Lifecycle flags (`0x0F`)
    pub stage_flags: u8,
    /// `[6..8]` Stratospheric / Troposcatter platform architecture (`1..=4`)
    pub platform_architecture: u16,
    /// `[8..12]` Strictly monotonic stratospheric epoch (`> 0`)
    pub stratospheric_epoch: u32,
    /// `[12..16]` Active phased-array cellular/mesh beam cells (`> 0`)
    pub active_beam_cells: u32,
    /// `[16..20]` Aggregate BLOS link throughput in Mbps (`> 0`)
    pub blos_throughput_mbps: u32,
    /// `[20..22]` Maximal-Ratio Combining (MRC) post-combining SNR in centibels (`>= 120`)
    pub mrc_combined_snr_cb: u16,
    /// `[22..24]` Rayleigh/Rician troposcatter multipath fading margin in centibels (`<= 300`)
    pub multipath_fading_margin_cb: u16,
    /// `[24..28]` Station-keeping stratospheric altitude in meters (`17,000..=25,000`)
    pub station_altitude_meters: u32,
    /// `[28..36]` Execution latency in nanoseconds (`<= 10,000,000`)
    pub execution_latency_ns: u64,
    /// `[36..68]` Stratospheric HAPS platform HGEI v3 identity
    pub haps_platform_hgei: HgeiV3,
    /// `[68..100]` BLOS ground scatter terminal HGEI v3 identity
    pub blos_ground_terminal_hgei: HgeiV3,
    /// `[100..132]` Station-Keeping Ephemeris Merkle Root
    pub station_ephemeris_merkle_root: [u8; 32],
    /// `[132..164]` Troposcatter Quad-Diversity MRC Digest
    pub troposcatter_mrc_digest: [u8; 32],
    /// `[164..196]` Latched Post-HAPS Mesh State Root
    pub post_haps_mesh_state_root: [u8; 32],
    /// `[196..208]` Zero-padded reserved bytes (`[0u8; 12]`)
    pub reserved: [u8; 12],
    /// `[208..240]` Keyed BLAKE3 MAC over `[0..208]`
    pub mac: [u8; 32],
}

fn validate_platform(platform: u16) -> Result<(), StratosphericHapsError> {
    match platform {
        PLATFORM_SOLAR_STRATOSPHERIC_GLIDER
        | PLATFORM_STRATOSPHERIC_SUPERPRESSURE_AEROSTAT
        | PLATFORM_TROPOSCATTER_BLOS_QUAD_DIVERSITY
        | PLATFORM_HYBRID_LEO_HAPS_OPTICAL_RF => Ok(()),
        other => Err(StratosphericHapsError::UnsupportedPlatformArchitecture(
            other,
        )),
    }
}

impl StratosphericHapsDescriptor {
    /// Derives the 32-byte MAC key from the HAPS platform and BLOS ground terminal HGEIs.
    pub fn derive_mac_key(haps: &HgeiV3, terminal: &HgeiV3) -> [u8; 32] {
        let mut mat = [0u8; 64];
        mat[0..32].copy_from_slice(&haps.0);
        mat[32..64].copy_from_slice(&terminal.0);
        let base_key = blake3_derive_key("HYPERII-V3-STRATOSPHERIC-HAPS-V1", &mat);
        blake3_keyed_hash(&base_key, DOMAIN_STRATOSPHERIC_HAPS)
    }

    /// Serializes the descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; STRATOSPHERIC_HAPS_WIRE_LEN] {
        let mut out = [0u8; STRATOSPHERIC_HAPS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.platform_architecture.to_le_bytes());
        out[8..12].copy_from_slice(&self.stratospheric_epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.active_beam_cells.to_le_bytes());
        out[16..20].copy_from_slice(&self.blos_throughput_mbps.to_le_bytes());
        out[20..22].copy_from_slice(&self.mrc_combined_snr_cb.to_le_bytes());
        out[22..24].copy_from_slice(&self.multipath_fading_margin_cb.to_le_bytes());
        out[24..28].copy_from_slice(&self.station_altitude_meters.to_le_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[36..68].copy_from_slice(&self.haps_platform_hgei.0);
        out[68..100].copy_from_slice(&self.blos_ground_terminal_hgei.0);
        out[100..132].copy_from_slice(&self.station_ephemeris_merkle_root);
        out[132..164].copy_from_slice(&self.troposcatter_mrc_digest);
        out[164..196].copy_from_slice(&self.post_haps_mesh_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Parses and authenticates a 240-byte wire buffer into a `StratosphericHapsDescriptor`.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, StratosphericHapsError> {
        if bytes.len() != STRATOSPHERIC_HAPS_WIRE_LEN {
            return Err(StratosphericHapsError::InvalidWireLength {
                expected: STRATOSPHERIC_HAPS_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != STRATOSPHERIC_HAPS_MAGIC {
            return Err(StratosphericHapsError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != STRATOSPHERIC_HAPS_VERSION {
            return Err(StratosphericHapsError::UnsupportedVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_STRATOSPHERIC_HAPS_STAGES {
            return Err(StratosphericHapsError::InvalidStageFlags(stage_flags));
        }

        let platform_architecture = u16::from_le_bytes([bytes[6], bytes[7]]);
        validate_platform(platform_architecture)?;

        let stratospheric_epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if stratospheric_epoch == 0 {
            return Err(StratosphericHapsError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let active_beam_cells = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if active_beam_cells == 0 {
            return Err(StratosphericHapsError::ZeroActiveBeamCells);
        }

        let blos_throughput_mbps = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if blos_throughput_mbps == 0 {
            return Err(StratosphericHapsError::ZeroBlosThroughput);
        }

        let mrc_combined_snr_cb = u16::from_le_bytes([bytes[20], bytes[21]]);
        if mrc_combined_snr_cb < MIN_MRC_COMBINED_SNR_CB {
            return Err(StratosphericHapsError::InsufficientMrcCombinedSnr {
                actual_cb: mrc_combined_snr_cb,
                min_required_cb: MIN_MRC_COMBINED_SNR_CB,
            });
        }

        let multipath_fading_margin_cb = u16::from_le_bytes([bytes[22], bytes[23]]);
        if multipath_fading_margin_cb > MAX_MULTIPATH_FADING_MARGIN_CB {
            return Err(StratosphericHapsError::ExcessiveMultipathFadingMargin {
                actual_cb: multipath_fading_margin_cb,
                max_allowed_cb: MAX_MULTIPATH_FADING_MARGIN_CB,
            });
        }

        let station_altitude_meters =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_STRATOSPHERIC_ALTITUDE_M..=MAX_STRATOSPHERIC_ALTITUDE_M)
            .contains(&station_altitude_meters)
        {
            return Err(StratosphericHapsError::OutOfBoundsStratosphericAltitude {
                actual_meters: station_altitude_meters,
                min_meters: MIN_STRATOSPHERIC_ALTITUDE_M,
                max_meters: MAX_STRATOSPHERIC_ALTITUDE_M,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_STRATOSPHERIC_HAPS_LATENCY_NS {
            return Err(StratosphericHapsError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_STRATOSPHERIC_HAPS_LATENCY_NS,
            });
        }

        let mut haps_bytes = [0u8; 32];
        haps_bytes.copy_from_slice(&bytes[36..68]);
        let haps_platform_hgei = HgeiV3(haps_bytes);

        let mut term_bytes = [0u8; 32];
        term_bytes.copy_from_slice(&bytes[68..100]);
        let blos_ground_terminal_hgei = HgeiV3(term_bytes);

        if haps_platform_hgei == blos_ground_terminal_hgei {
            return Err(StratosphericHapsError::IdenticalEndpoints);
        }

        let mut station_ephemeris_merkle_root = [0u8; 32];
        station_ephemeris_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut troposcatter_mrc_digest = [0u8; 32];
        troposcatter_mrc_digest.copy_from_slice(&bytes[132..164]);

        let mut post_haps_mesh_state_root = [0u8; 32];
        post_haps_mesh_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(StratosphericHapsError::NonZeroReservedPadding);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let key = Self::derive_mac_key(&haps_platform_hgei, &blos_ground_terminal_hgei);
        let expected_mac = blake3_keyed_hash(&key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(StratosphericHapsError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            platform_architecture,
            stratospheric_epoch,
            active_beam_cells,
            blos_throughput_mbps,
            mrc_combined_snr_cb,
            multipath_fading_margin_cb,
            station_altitude_meters,
            execution_latency_ns,
            haps_platform_hgei,
            blos_ground_terminal_hgei,
            station_ephemeris_merkle_root,
            troposcatter_mrc_digest,
            post_haps_mesh_state_root,
            reserved,
            mac,
        })
    }

    /// Re-verifies the keyed BLAKE3 MAC in-place.
    pub fn verify_mac(&self) -> Result<(), StratosphericHapsError> {
        let wire = self.to_wire_bytes();
        let key = Self::derive_mac_key(&self.haps_platform_hgei, &self.blos_ground_terminal_hgei);
        let expected = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac != expected {
            return Err(StratosphericHapsError::MacVerificationFailed);
        }
        Ok(())
    }
}

/// Stateful 3-step engine for Stage 128 Stratospheric HAPS & Tropospheric Scatter Mesh.
#[derive(Debug, Clone)]
pub struct StratosphericHapsEngine {
    pub haps_platform_hgei: HgeiV3,
    pub blos_ground_terminal_hgei: HgeiV3,
    pub current_state_root: [u8; 32],
    pub last_stratospheric_epoch: u32,
}

impl StratosphericHapsEngine {
    /// Initializes a new `StratosphericHapsEngine`, enforcing distinct HAPS platform and ground terminal HGEIs.
    pub fn new(
        haps_platform_hgei: HgeiV3,
        blos_ground_terminal_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, StratosphericHapsError> {
        if haps_platform_hgei == blos_ground_terminal_hgei {
            return Err(StratosphericHapsError::IdenticalEndpoints);
        }
        Ok(Self {
            haps_platform_hgei,
            blos_ground_terminal_hgei,
            current_state_root: genesis_state_root,
            last_stratospheric_epoch: 0,
        })
    }

    /// **Step 1**: Validates stratospheric station-keeping waypoints, enforcing lower-stratosphere
    /// altitude bounds ($17{,}000..=25{,}000\text{ m}$) and regenerative solar-battery reserve ($\ge 200\text{ permille}$),
    /// and derives the Station-Keeping Ephemeris Merkle Root.
    pub fn execute_step1_stabilize_stratospheric_station(
        &self,
        platform_architecture: u16,
        waypoints: &[StratosphericWaypointEntry],
    ) -> Result<[u8; 32], StratosphericHapsError> {
        validate_platform(platform_architecture)?;
        if waypoints.is_empty() {
            return Err(StratosphericHapsError::EmptyStationWaypoints);
        }

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(waypoints.len());
        for wp in waypoints {
            if !(MIN_STRATOSPHERIC_ALTITUDE_M..=MAX_STRATOSPHERIC_ALTITUDE_M)
                .contains(&wp.altitude_meters)
            {
                return Err(StratosphericHapsError::OutOfBoundsStratosphericAltitude {
                    actual_meters: wp.altitude_meters,
                    min_meters: MIN_STRATOSPHERIC_ALTITUDE_M,
                    max_meters: MAX_STRATOSPHERIC_ALTITUDE_M,
                });
            }
            if wp.solar_battery_reserve_permille < MIN_SOLAR_RESERVE_PERMILLE {
                return Err(StratosphericHapsError::InsufficientSolarBatteryReserve {
                    actual_permille: wp.solar_battery_reserve_permille,
                    min_required_permille: MIN_SOLAR_RESERVE_PERMILLE,
                });
            }

            let mut buf = Vec::with_capacity(80);
            buf.extend_from_slice(DOMAIN_STRATOSPHERIC_HAPS);
            buf.extend_from_slice(b":STEP1:STATION_WAYPOINT:");
            buf.extend_from_slice(&platform_architecture.to_le_bytes());
            buf.extend_from_slice(&wp.waypoint_index.to_le_bytes());
            buf.extend_from_slice(&wp.altitude_meters.to_le_bytes());
            buf.extend_from_slice(&wp.solar_battery_reserve_permille.to_le_bytes());
            buf.extend_from_slice(&wp.kinematic_ephemeris_digest);
            leaves.push(blake3_hash(&buf));
        }

        while leaves.len() > 1 {
            let mut next = Vec::with_capacity(leaves.len().div_ceil(2));
            for pair in leaves.chunks(2) {
                let mut comb = [0u8; 64];
                comb[0..32].copy_from_slice(&pair[0]);
                if pair.len() == 2 {
                    comb[32..64].copy_from_slice(&pair[1]);
                } else {
                    comb[32..64].copy_from_slice(&pair[0]);
                }
                next.push(blake3_hash(&comb));
            }
            leaves = next;
        }

        Ok(leaves[0])
    }

    /// **Step 2**: Combines Beyond-Line-of-Sight (BLOS) troposcatter diversity branches via
    /// Maximal-Ratio Combining (MRC), enforcing post-combining SNR ($\ge 120\text{ cB}$) and
    /// Rayleigh/Rician multipath fading margin ($\le 300\text{ cB}$), and derives the Troposcatter MRC Digest.
    pub fn execute_step2_combine_troposcatter_diversity(
        &self,
        branches: &[TroposcatterDiversityBranchEntry],
    ) -> Result<[u8; 32], StratosphericHapsError> {
        if branches.is_empty() {
            return Err(StratosphericHapsError::EmptyDiversityBranches);
        }

        let mut acc = Vec::with_capacity(64 + branches.len() * 44);
        acc.extend_from_slice(DOMAIN_STRATOSPHERIC_HAPS);
        acc.extend_from_slice(b":STEP2:TROPOSCATTER_MRC:");
        acc.extend_from_slice(&self.haps_platform_hgei.0);
        acc.extend_from_slice(&self.blos_ground_terminal_hgei.0);

        for br in branches {
            if br.branch_snr_cb < MIN_MRC_COMBINED_SNR_CB {
                return Err(StratosphericHapsError::InsufficientMrcCombinedSnr {
                    actual_cb: br.branch_snr_cb,
                    min_required_cb: MIN_MRC_COMBINED_SNR_CB,
                });
            }
            if br.fading_margin_cb > MAX_MULTIPATH_FADING_MARGIN_CB {
                return Err(StratosphericHapsError::ExcessiveMultipathFadingMargin {
                    actual_cb: br.fading_margin_cb,
                    max_allowed_cb: MAX_MULTIPATH_FADING_MARGIN_CB,
                });
            }

            acc.extend_from_slice(&br.branch_index.to_le_bytes());
            acc.extend_from_slice(&br.branch_snr_cb.to_le_bytes());
            acc.extend_from_slice(&br.fading_margin_cb.to_le_bytes());
            acc.extend_from_slice(&br.equalizer_syndrome_digest);
        }

        Ok(blake3_hash(&acc))
    }

    /// **Step 3**: Latches the post-HAPS mesh state root, enforces strictly monotonic epoch progression,
    /// verifies latency SLO ($\le 10.0\text{ ms}$), and produces a signed 240-byte `StratosphericHapsDescriptor`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_stratospheric_mesh_state(
        &mut self,
        stratospheric_epoch: u32,
        platform_architecture: u16,
        active_beam_cells: u32,
        blos_throughput_mbps: u32,
        mrc_combined_snr_cb: u16,
        multipath_fading_margin_cb: u16,
        station_altitude_meters: u32,
        station_ephemeris_merkle_root: [u8; 32],
        troposcatter_mrc_digest: [u8; 32],
    ) -> Result<StratosphericHapsDescriptor, StratosphericHapsError> {
        let t0 = Instant::now();

        validate_platform(platform_architecture)?;
        if stratospheric_epoch <= self.last_stratospheric_epoch {
            return Err(StratosphericHapsError::InvalidEpochProgression {
                previous: self.last_stratospheric_epoch,
                attempted: stratospheric_epoch,
            });
        }
        if active_beam_cells == 0 {
            return Err(StratosphericHapsError::ZeroActiveBeamCells);
        }
        if blos_throughput_mbps == 0 {
            return Err(StratosphericHapsError::ZeroBlosThroughput);
        }
        if mrc_combined_snr_cb < MIN_MRC_COMBINED_SNR_CB {
            return Err(StratosphericHapsError::InsufficientMrcCombinedSnr {
                actual_cb: mrc_combined_snr_cb,
                min_required_cb: MIN_MRC_COMBINED_SNR_CB,
            });
        }
        if multipath_fading_margin_cb > MAX_MULTIPATH_FADING_MARGIN_CB {
            return Err(StratosphericHapsError::ExcessiveMultipathFadingMargin {
                actual_cb: multipath_fading_margin_cb,
                max_allowed_cb: MAX_MULTIPATH_FADING_MARGIN_CB,
            });
        }
        if !(MIN_STRATOSPHERIC_ALTITUDE_M..=MAX_STRATOSPHERIC_ALTITUDE_M)
            .contains(&station_altitude_meters)
        {
            return Err(StratosphericHapsError::OutOfBoundsStratosphericAltitude {
                actual_meters: station_altitude_meters,
                min_meters: MIN_STRATOSPHERIC_ALTITUDE_M,
                max_meters: MAX_STRATOSPHERIC_ALTITUDE_M,
            });
        }

        let mut state_material = Vec::with_capacity(240);
        state_material.extend_from_slice(DOMAIN_STRATOSPHERIC_HAPS);
        state_material.extend_from_slice(b":STEP3:STATE_ROOT:");
        state_material.extend_from_slice(&self.current_state_root);
        state_material.extend_from_slice(&station_ephemeris_merkle_root);
        state_material.extend_from_slice(&troposcatter_mrc_digest);
        state_material.extend_from_slice(&self.haps_platform_hgei.0);
        state_material.extend_from_slice(&self.blos_ground_terminal_hgei.0);
        state_material.extend_from_slice(&stratospheric_epoch.to_le_bytes());
        state_material.extend_from_slice(&platform_architecture.to_le_bytes());
        state_material.extend_from_slice(&active_beam_cells.to_le_bytes());
        state_material.extend_from_slice(&blos_throughput_mbps.to_le_bytes());
        state_material.extend_from_slice(&mrc_combined_snr_cb.to_le_bytes());
        state_material.extend_from_slice(&multipath_fading_margin_cb.to_le_bytes());
        state_material.extend_from_slice(&station_altitude_meters.to_le_bytes());

        let post_haps_mesh_state_root = blake3_hash(&state_material);
        let execution_latency_ns = (t0.elapsed().as_nanos() as u64).max(1);
        if execution_latency_ns > MAX_STRATOSPHERIC_HAPS_LATENCY_NS {
            return Err(StratosphericHapsError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_STRATOSPHERIC_HAPS_LATENCY_NS,
            });
        }

        let mut desc = StratosphericHapsDescriptor {
            magic: STRATOSPHERIC_HAPS_MAGIC,
            version: STRATOSPHERIC_HAPS_VERSION,
            stage_flags: FLAG_ALL_STRATOSPHERIC_HAPS_STAGES,
            platform_architecture,
            stratospheric_epoch,
            active_beam_cells,
            blos_throughput_mbps,
            mrc_combined_snr_cb,
            multipath_fading_margin_cb,
            station_altitude_meters,
            execution_latency_ns,
            haps_platform_hgei: self.haps_platform_hgei,
            blos_ground_terminal_hgei: self.blos_ground_terminal_hgei,
            station_ephemeris_merkle_root,
            troposcatter_mrc_digest,
            post_haps_mesh_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire_prefix = desc.to_wire_bytes();
        let key = StratosphericHapsDescriptor::derive_mac_key(
            &self.haps_platform_hgei,
            &self.blos_ground_terminal_hgei,
        );
        desc.mac = blake3_keyed_hash(&key, &wire_prefix[0..208]);

        self.current_state_root = post_haps_mesh_state_root;
        self.last_stratospheric_epoch = stratospheric_epoch;

        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_waypoints() -> Vec<StratosphericWaypointEntry> {
        vec![
            StratosphericWaypointEntry {
                waypoint_index: 0,
                altitude_meters: 20_400,
                solar_battery_reserve_permille: 780,
                kinematic_ephemeris_digest: [0x21u8; 32],
            },
            StratosphericWaypointEntry {
                waypoint_index: 1,
                altitude_meters: 20_550,
                solar_battery_reserve_permille: 775,
                kinematic_ephemeris_digest: [0x22u8; 32],
            },
        ]
    }

    fn sample_branches() -> Vec<TroposcatterDiversityBranchEntry> {
        vec![
            TroposcatterDiversityBranchEntry {
                branch_index: 0,
                branch_snr_cb: 215,
                fading_margin_cb: 140,
                equalizer_syndrome_digest: [0x41u8; 32],
            },
            TroposcatterDiversityBranchEntry {
                branch_index: 1,
                branch_snr_cb: 225,
                fading_margin_cb: 135,
                equalizer_syndrome_digest: [0x42u8; 32],
            },
        ]
    }

    #[test]
    fn unit_stage128_stratospheric_haps_wire_roundtrip() {
        let haps = HgeiV3([0xC1u8; 32]);
        let term = HgeiV3([0xC2u8; 32]);
        let mut engine = StratosphericHapsEngine::new(haps, term, [0x66u8; 32]).unwrap();

        let ephem_root = engine
            .execute_step1_stabilize_stratospheric_station(
                PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
                &sample_waypoints(),
            )
            .unwrap();
        let mrc_digest = engine
            .execute_step2_combine_troposcatter_diversity(&sample_branches())
            .unwrap();
        let desc = engine
            .execute_step3_latch_stratospheric_mesh_state(
                1,
                PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
                64,
                2_400,
                220,
                140,
                20_500,
                ephem_root,
                mrc_digest,
            )
            .unwrap();

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), STRATOSPHERIC_HAPS_WIRE_LEN);
        let parsed = StratosphericHapsDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(parsed, desc);
        assert!(parsed.verify_mac().is_ok());
    }

    #[test]
    fn unit_stage128_altitude_and_solar_reserve_bounds_rejection() {
        let haps = HgeiV3([0xC1u8; 32]);
        let term = HgeiV3([0xC2u8; 32]);
        let engine = StratosphericHapsEngine::new(haps, term, [0x66u8; 32]).unwrap();

        let mut low_alt = sample_waypoints();
        low_alt[0].altitude_meters = 12_000; // < 17,000 m
        assert!(matches!(
            engine.execute_step1_stabilize_stratospheric_station(
                PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
                &low_alt
            ),
            Err(StratosphericHapsError::OutOfBoundsStratosphericAltitude { .. })
        ));

        let mut low_solar = sample_waypoints();
        low_solar[0].solar_battery_reserve_permille = 120; // < 200 permille
        assert!(matches!(
            engine.execute_step1_stabilize_stratospheric_station(
                PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
                &low_solar
            ),
            Err(StratosphericHapsError::InsufficientSolarBatteryReserve { .. })
        ));
    }

    #[test]
    fn unit_stage128_mrc_snr_fading_and_epoch_regression_rejection() {
        let haps = HgeiV3([0xC1u8; 32]);
        let term = HgeiV3([0xC2u8; 32]);
        let mut engine = StratosphericHapsEngine::new(haps, term, [0x66u8; 32]).unwrap();

        let mut low_snr = sample_branches();
        low_snr[0].branch_snr_cb = 90; // < 120 cB
        assert!(matches!(
            engine.execute_step2_combine_troposcatter_diversity(&low_snr),
            Err(StratosphericHapsError::InsufficientMrcCombinedSnr { .. })
        ));

        let mut high_fading = sample_branches();
        high_fading[0].fading_margin_cb = 360; // > 300 cB
        assert!(matches!(
            engine.execute_step2_combine_troposcatter_diversity(&high_fading),
            Err(StratosphericHapsError::ExcessiveMultipathFadingMargin { .. })
        ));

        let ephem_root = engine
            .execute_step1_stabilize_stratospheric_station(
                PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
                &sample_waypoints(),
            )
            .unwrap();
        let mrc_digest = engine
            .execute_step2_combine_troposcatter_diversity(&sample_branches())
            .unwrap();
        let _ = engine
            .execute_step3_latch_stratospheric_mesh_state(
                2,
                PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
                64,
                2_400,
                220,
                140,
                20_500,
                ephem_root,
                mrc_digest,
            )
            .unwrap();

        assert!(matches!(
            engine.execute_step3_latch_stratospheric_mesh_state(
                2,
                PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
                64,
                2_400,
                220,
                140,
                20_500,
                ephem_root,
                mrc_digest,
            ),
            Err(StratosphericHapsError::InvalidEpochProgression { .. })
        ));
    }
}
