#![forbid(unsafe_code)]
//! # Stage 138: Atmospheric Muon Tomography & Cosmic-Ray Scattering Extreme-Depth Geo-Positioning Mesh Engine
//!
//! Master Specification Chapter 3, 122, Table 11.7 (`CONF-120`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-399`).
//!
//! Provides verifiable atmospheric muon track telemetry, multiple Coulomb scattering density tomogram
//! reconstruction, subterranean 3D geo-positioning fixes, and extreme-depth ad-hoc mesh coordination
//! across deep boreholes, underground bunkers, natural caverns, and subsea geological formations. Enforces
//! transmission muography, Coulomb scattering, borehole scintillator, and Cherenkov profiles, overburden
//! bounds ($10..=10{,}000\text{ m.w.e.}$), geo-positioning precision thresholds ($\le 10{,}000\text{ mm}$ =
//! $10.0\text{ m}$), cosmic ray flux bounds ($100..=1{,}000‰$), strictly monotonic epoch progression, and
//! canonical 240-byte wire descriptors (`HMUM`) authenticated under domain
//! `HYPERII-V3-MUON-TOMOGRAPHY-MESH-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 138 Muon Tomography Mesh.
pub const DOMAIN_MUON_TOMOGRAPHY_MESH_STR: &str = "HYPERII-V3-MUON-TOMOGRAPHY-MESH-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_MUON_TOMOGRAPHY_MESH: &[u8] = b"HYPERII-V3-MUON-TOMOGRAPHY-MESH-V1";

/// 4-byte wire magic `HMUM` (`[0x48, 0x4D, 0x55, 0x4D]`).
pub const MUON_TOMOGRAPHY_MESH_MAGIC: [u8; 4] = [0x48, 0x4D, 0x55, 0x4D];

/// Canonical wire length for `MuonTomographyMeshDescriptor` (240 bytes).
pub const MUON_TOMOGRAPHY_MESH_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const MUON_TOMOGRAPHY_MESH_VERSION: u8 = 1;

/// Stage flag bit 0: Atmospheric muon track trajectories recorded and verified against overburden attenuation.
pub const FLAG_MUON_TRACKS_RECORDED: u8 = 0x01;
/// Stage flag bit 1: Multiple Coulomb scattering density distribution tomogram resolved.
pub const FLAG_COULOMB_SCATTERING_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Subterranean 3D geo-positioning fix computed within precision threshold.
pub const FLAG_SUBTERRANEAN_FIX_COMPUTED: u8 = 0x04;
/// Stage flag bit 3: Muon tomography mesh state root latched and epoch progression sealed.
pub const FLAG_MUON_MESH_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_MUON_MESH_STAGES: u8 = FLAG_MUON_TRACKS_RECORDED
    | FLAG_COULOMB_SCATTERING_RESOLVED
    | FLAG_SUBTERRANEAN_FIX_COMPUTED
    | FLAG_MUON_MESH_LATCHED;

/// Tomography Profile 1: Transmission Muography (flux absorption attenuation).
pub const PROFILE_TRANSMISSION_MUOGRAPHY: u16 = 1;
/// Tomography Profile 2: Multiple Coulomb Scattering Density Reconstruction.
pub const PROFILE_COULOMB_SCATTERING_DENSITY: u16 = 2;
/// Tomography Profile 3: Borehole-Deployed Plastic Scintillator Strip Detector Array.
pub const PROFILE_BOREHOLE_SCINTILLATOR_ARRAY: u16 = 3;
/// Tomography Profile 4: Deep-Ocean / Deep-Ice Cherenkov Optical Detector Mesh.
pub const PROFILE_DEEP_OCEAN_CHERENKOV_MUON: u16 = 4;

/// Minimum allowable muon track events per tomography window (`64`).
pub const MIN_MUON_TRACKS: u32 = 64;
/// Maximum allowable muon track events per tomography window (`65,536`).
pub const MAX_MUON_TRACKS: u32 = 65_536;

/// Minimum geological overburden in meters of water equivalent (`10 m.w.e.`).
pub const MIN_OVERBURDEN_MWE: u32 = 10;
/// Maximum geological overburden in meters of water equivalent (`10,000 m.w.e.`).
pub const MAX_OVERBURDEN_MWE: u32 = 10_000;

/// Minimum mean scattering angle in centi-degrees (`10 cdeg` = `0.10 deg`).
pub const MIN_MEAN_SCATTERING_ANGLE_CDEG: u16 = 10;
/// Maximum mean scattering angle in centi-degrees (`4,500 cdeg` = `45.00 deg`).
pub const MAX_MEAN_SCATTERING_ANGLE_CDEG: u16 = 4_500;

/// Minimum density resolution in permille (`10‰` = `0.010 g/cm^3`).
pub const MIN_DENSITY_RESOLUTION_PERMILLE: u16 = 10;
/// Maximum density resolution in permille (`1,000‰` = `1.000 g/cm^3`).
pub const MAX_DENSITY_RESOLUTION_PERMILLE: u16 = 1_000;

/// Minimum geo-positioning fix precision in millimeters (`10 mm`).
pub const MIN_POSITION_FIX_PRECISION_MM: u16 = 10;
/// Maximum allowable geo-positioning fix precision threshold in millimeters (`10,000 mm` = `10.0 m`).
pub const MAX_POSITION_FIX_PRECISION_MM: u16 = 10_000;

/// Minimum cosmic ray relative flux in permille (`100‰` = `10.0%` sea level).
pub const MIN_COSMIC_RAY_FLUX_PERMILLE: u16 = 100;
/// Maximum cosmic ray relative flux in permille (`1,000‰` = `100.0%` sea level).
pub const MAX_COSMIC_RAY_FLUX_PERMILLE: u16 = 1_000;

/// Maximum execution latency SLO for muon tomography mesh lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_MUON_TOMOGRAPHY_LATENCY_NS: u64 = 10_000_000;

/// Individual particle track trajectory telemetry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuonTrackTrajectoryEntry {
    /// Zero-based track index within epoch.
    pub track_index: u32,
    /// Measured track zenith angle in centi-degrees (`0..=9,000 cdeg`).
    pub zenith_angle_cdeg: u16,
    /// Measured track azimuth angle in centi-degrees (`0..=36,000 cdeg`).
    pub azimuth_angle_cdeg: u16,
    /// Estimated muon particle energy in gigaelectronvolts (`1..=10,000 GeV`).
    pub estimated_energy_gev: u32,
    /// Detector pair time-of-flight in picoseconds.
    pub time_of_flight_ps: u32,
    /// Particle trajectory commitment digest.
    pub track_digest: [u8; 32],
}

/// 3D geological density tomogram voxel reconstruction entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DensityTomographyVoxelEntry {
    /// Spatial voxel identifier.
    pub voxel_id: u32,
    /// Spatial X coordinate relative to surface array reference in meters.
    pub coordinate_x_m: i32,
    /// Spatial Y coordinate relative to surface array reference in meters.
    pub coordinate_y_m: i32,
    /// Depth coordinate Z in meters (negative subterranean).
    pub coordinate_z_m: i32,
    /// Reconstructed medium bulk density in permille grams per cubic centimeter (`1,000..=5,000‰ g/cm^3`).
    pub density_g_per_cm3_permille: u16,
    /// Voxel spatial density reconstruction digest.
    pub voxel_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 138 Muon Tomography & Geo-Positioning Mesh Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MuonTomographyMeshDescriptor {
    /// Magic identifier bytes (`HMUM` = `[0x48, 0x4D, 0x55, 0x4D]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Tomography profile (`PROFILE_*`, 1..=4).
    pub tomography_profile: u16,
    /// Strictly monotonic tomography epoch counter ($E_{i+1} > E_i$).
    pub tomography_epoch: u32,
    /// Total muon tracks recorded in epoch ($64..=65{,}536$).
    pub muon_tracks: u32,
    /// Subterranean overburden depth in meters of water equivalent ($10..=10{,}000\text{ m.w.e.}$).
    pub overburden_mwe: u32,
    /// Mean multiple Coulomb scattering angle in centi-degrees ($10..=4{,}500\text{ cdeg}$).
    pub mean_scattering_angle_cdeg: u16,
    /// Density resolution in permille ($10..=1{,}000‰$).
    pub density_resolution_permille: u16,
    /// 3D geo-positioning fix precision in millimeters ($\le 10{,}000\text{ mm}$).
    pub position_fix_precision_mm: u16,
    /// Relative cosmic ray flux in permille ($100..=1{,}000‰$).
    pub cosmic_ray_flux_permille: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the surface tracker detector array node.
    pub surface_tracker_detector_hgei: [u8; 32],
    /// HGEI identity of the subterranean receiver or probe node.
    pub subterranean_receiver_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all recorded muon track trajectories.
    pub muon_track_merkle_root: [u8; 32],
    /// Digest over all density tomography voxels and Coulomb scattering entries.
    pub scattering_tomogram_digest: [u8; 32],
    /// Latched post-tomography state root binding previous epoch and current telemetry.
    pub latched_post_tomography_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for MuonTomographyMeshDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuonTomographyMeshDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("tomography_profile", &self.tomography_profile)
            .field("tomography_epoch", &self.tomography_epoch)
            .field("muon_tracks", &self.muon_tracks)
            .field("overburden_mwe", &self.overburden_mwe)
            .field(
                "mean_scattering_angle_cdeg",
                &self.mean_scattering_angle_cdeg,
            )
            .field(
                "density_resolution_permille",
                &self.density_resolution_permille,
            )
            .field("position_fix_precision_mm", &self.position_fix_precision_mm)
            .field("cosmic_ray_flux_permille", &self.cosmic_ray_flux_permille)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "surface_tracker_detector_hgei",
                &format_args!("{:02X?}...", &self.surface_tracker_detector_hgei[0..4]),
            )
            .field(
                "subterranean_receiver_node_hgei",
                &format_args!("{:02X?}...", &self.subterranean_receiver_node_hgei[0..4]),
            )
            .field(
                "muon_track_merkle_root",
                &format_args!("{:02X?}...", &self.muon_track_merkle_root[0..4]),
            )
            .field(
                "scattering_tomogram_digest",
                &format_args!("{:02X?}...", &self.scattering_tomogram_digest[0..4]),
            )
            .field(
                "latched_post_tomography_state_root",
                &format_args!("{:02X?}...", &self.latched_post_tomography_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Muon Tomography & Geo-Positioning Mesh Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuonTomographyMeshError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid tomography profile identifier.
    InvalidTomographyProfile(u16),
    /// Non-monotonic tomography epoch counter.
    NonMonotonicTomographyEpoch { current: u32, proposed: u32 },
    /// Recorded muon track count outside allowable bounds.
    InvalidMuonTrackCount { count: usize, min: u32, max: u32 },
    /// Geological overburden depth outside allowable bounds.
    OverburdenOutOfRange {
        actual_mwe: u32,
        min_mwe: u32,
        max_mwe: u32,
    },
    /// Mean scattering angle outside allowable range.
    ScatteringAngleOutOfRange {
        actual_cdeg: u16,
        min_cdeg: u16,
        max_cdeg: u16,
    },
    /// Density resolution outside allowable range.
    DensityResolutionOutOfRange {
        actual_permille: u16,
        min_permille: u16,
        max_permille: u16,
    },
    /// Subterranean 3D geo-positioning fix precision exceeds maximum allowable error threshold.
    PositionFixPrecisionExceeded { actual_mm: u16, max_mm: u16 },
    /// Cosmic ray flux outside allowable bounds.
    CosmicRayFluxOutOfRange {
        actual_permille: u16,
        min_permille: u16,
        max_permille: u16,
    },
    /// Execution latency exceeds strict SLO budget.
    LatencySloExceeded { elapsed_ns: u64, limit_ns: u64 },
    /// Surface tracker detector and subterranean receiver endpoints are identical.
    IdenticalEndpoints,
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Reserved bytes contain non-zero data.
    NonZeroReservedBytes,
}

impl fmt::Display for MuonTomographyMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid magic bytes: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteFlags(fl) => write!(f, "Incomplete lifecycle flags: 0x{fl:02X}"),
            Self::InvalidTomographyProfile(p) => write!(f, "Invalid tomography profile: {p}"),
            Self::NonMonotonicTomographyEpoch { current, proposed } => write!(
                f,
                "Non-monotonic tomography epoch: proposed {proposed} <= current {current}"
            ),
            Self::InvalidMuonTrackCount { count, min, max } => {
                write!(f, "Muon track count {count} out of bounds [{min}..={max}]")
            }
            Self::OverburdenOutOfRange {
                actual_mwe,
                min_mwe,
                max_mwe,
            } => {
                write!(
                    f,
                    "Overburden {actual_mwe} m.w.e. out of bounds [{min_mwe}..={max_mwe} m.w.e.]"
                )
            }
            Self::ScatteringAngleOutOfRange {
                actual_cdeg,
                min_cdeg,
                max_cdeg,
            } => {
                write!(
                    f,
                    "Scattering angle {actual_cdeg} cdeg out of bounds [{min_cdeg}..={max_cdeg} cdeg]"
                )
            }
            Self::DensityResolutionOutOfRange {
                actual_permille,
                min_permille,
                max_permille,
            } => {
                write!(
                    f,
                    "Density resolution {actual_permille}‰ out of bounds [{min_permille}..={max_permille}‰]"
                )
            }
            Self::PositionFixPrecisionExceeded { actual_mm, max_mm } => {
                write!(
                    f,
                    "Position fix precision {actual_mm} mm exceeds threshold {max_mm} mm"
                )
            }
            Self::CosmicRayFluxOutOfRange {
                actual_permille,
                min_permille,
                max_permille,
            } => {
                write!(
                    f,
                    "Cosmic ray flux {actual_permille}‰ out of bounds [{min_permille}..={max_permille}‰]"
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
                    "Surface tracker detector and subterranean receiver cannot be identical"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::NonZeroReservedBytes => write!(f, "Reserved bytes must be all zero"),
        }
    }
}

impl std::error::Error for MuonTomographyMeshError {}

impl MuonTomographyMeshDescriptor {
    /// Derives the 32-byte MAC key using BLAKE3 derive_key with endpoints and domain context.
    pub fn derive_mac_key(surface_node: &[u8; 32], subterranean_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(surface_node);
        key_material[32..64].copy_from_slice(subterranean_node);
        blake3_derive_key(DOMAIN_MUON_TOMOGRAPHY_MESH_STR, &key_material)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(
            &self.surface_tracker_detector_hgei,
            &self.subterranean_receiver_node_hgei,
        );
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies that the embedded MAC matches the computed keyed hash.
    pub fn verify_mac(&self) -> Result<(), MuonTomographyMeshError> {
        let expected = self.compute_mac();
        if self.mac == expected {
            Ok(())
        } else {
            Err(MuonTomographyMeshError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; MUON_TOMOGRAPHY_MESH_WIRE_LEN] {
        let mut buf = [0u8; MUON_TOMOGRAPHY_MESH_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.tomography_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.tomography_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.muon_tracks.to_be_bytes());
        buf[16..20].copy_from_slice(&self.overburden_mwe.to_be_bytes());
        buf[20..22].copy_from_slice(&self.mean_scattering_angle_cdeg.to_be_bytes());
        buf[22..24].copy_from_slice(&self.density_resolution_permille.to_be_bytes());
        buf[24..26].copy_from_slice(&self.position_fix_precision_mm.to_be_bytes());
        buf[26..28].copy_from_slice(&self.cosmic_ray_flux_permille.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.surface_tracker_detector_hgei);
        buf[68..100].copy_from_slice(&self.subterranean_receiver_node_hgei);
        buf[100..132].copy_from_slice(&self.muon_track_merkle_root);
        buf[132..164].copy_from_slice(&self.scattering_tomogram_digest);
        buf[164..196].copy_from_slice(&self.latched_post_tomography_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(
        bytes: &[u8; MUON_TOMOGRAPHY_MESH_WIRE_LEN],
    ) -> Result<Self, MuonTomographyMeshError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != MUON_TOMOGRAPHY_MESH_MAGIC {
            return Err(MuonTomographyMeshError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != MUON_TOMOGRAPHY_MESH_VERSION {
            return Err(MuonTomographyMeshError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_MUON_MESH_STAGES) != FLAG_ALL_MUON_MESH_STAGES {
            return Err(MuonTomographyMeshError::IncompleteFlags(flags));
        }

        let tomography_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_TRANSMISSION_MUOGRAPHY..=PROFILE_DEEP_OCEAN_CHERENKOV_MUON)
            .contains(&tomography_profile)
        {
            return Err(MuonTomographyMeshError::InvalidTomographyProfile(
                tomography_profile,
            ));
        }

        let tomography_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let muon_tracks = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_MUON_TRACKS..=MAX_MUON_TRACKS).contains(&muon_tracks) {
            return Err(MuonTomographyMeshError::InvalidMuonTrackCount {
                count: muon_tracks as usize,
                min: MIN_MUON_TRACKS,
                max: MAX_MUON_TRACKS,
            });
        }

        let overburden_mwe = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OVERBURDEN_MWE..=MAX_OVERBURDEN_MWE).contains(&overburden_mwe) {
            return Err(MuonTomographyMeshError::OverburdenOutOfRange {
                actual_mwe: overburden_mwe,
                min_mwe: MIN_OVERBURDEN_MWE,
                max_mwe: MAX_OVERBURDEN_MWE,
            });
        }

        let mean_scattering_angle_cdeg = u16::from_be_bytes([bytes[20], bytes[21]]);
        if !(MIN_MEAN_SCATTERING_ANGLE_CDEG..=MAX_MEAN_SCATTERING_ANGLE_CDEG)
            .contains(&mean_scattering_angle_cdeg)
        {
            return Err(MuonTomographyMeshError::ScatteringAngleOutOfRange {
                actual_cdeg: mean_scattering_angle_cdeg,
                min_cdeg: MIN_MEAN_SCATTERING_ANGLE_CDEG,
                max_cdeg: MAX_MEAN_SCATTERING_ANGLE_CDEG,
            });
        }

        let density_resolution_permille = u16::from_be_bytes([bytes[22], bytes[23]]);
        if !(MIN_DENSITY_RESOLUTION_PERMILLE..=MAX_DENSITY_RESOLUTION_PERMILLE)
            .contains(&density_resolution_permille)
        {
            return Err(MuonTomographyMeshError::DensityResolutionOutOfRange {
                actual_permille: density_resolution_permille,
                min_permille: MIN_DENSITY_RESOLUTION_PERMILLE,
                max_permille: MAX_DENSITY_RESOLUTION_PERMILLE,
            });
        }

        let position_fix_precision_mm = u16::from_be_bytes([bytes[24], bytes[25]]);
        if position_fix_precision_mm > MAX_POSITION_FIX_PRECISION_MM {
            return Err(MuonTomographyMeshError::PositionFixPrecisionExceeded {
                actual_mm: position_fix_precision_mm,
                max_mm: MAX_POSITION_FIX_PRECISION_MM,
            });
        }

        let cosmic_ray_flux_permille = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_COSMIC_RAY_FLUX_PERMILLE..=MAX_COSMIC_RAY_FLUX_PERMILLE)
            .contains(&cosmic_ray_flux_permille)
        {
            return Err(MuonTomographyMeshError::CosmicRayFluxOutOfRange {
                actual_permille: cosmic_ray_flux_permille,
                min_permille: MIN_COSMIC_RAY_FLUX_PERMILLE,
                max_permille: MAX_COSMIC_RAY_FLUX_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_MUON_TOMOGRAPHY_LATENCY_NS {
            return Err(MuonTomographyMeshError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                limit_ns: MAX_MUON_TOMOGRAPHY_LATENCY_NS,
            });
        }

        let mut surface_tracker_detector_hgei = [0u8; 32];
        surface_tracker_detector_hgei.copy_from_slice(&bytes[36..68]);

        let mut subterranean_receiver_node_hgei = [0u8; 32];
        subterranean_receiver_node_hgei.copy_from_slice(&bytes[68..100]);

        if surface_tracker_detector_hgei == subterranean_receiver_node_hgei {
            return Err(MuonTomographyMeshError::IdenticalEndpoints);
        }

        let mut muon_track_merkle_root = [0u8; 32];
        muon_track_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut scattering_tomogram_digest = [0u8; 32];
        scattering_tomogram_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_tomography_state_root = [0u8; 32];
        latched_post_tomography_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(MuonTomographyMeshError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            tomography_profile,
            tomography_epoch,
            muon_tracks,
            overburden_mwe,
            mean_scattering_angle_cdeg,
            density_resolution_permille,
            position_fix_precision_mm,
            cosmic_ray_flux_permille,
            execution_latency_ns,
            surface_tracker_detector_hgei,
            subterranean_receiver_node_hgei,
            muon_track_merkle_root,
            scattering_tomogram_digest,
            latched_post_tomography_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine implementing the 3-step lifecycle for Stage 138 Muon Tomography & Geo-Positioning Mesh.
#[derive(Debug, Clone)]
pub struct MuonTomographyMeshEngine {
    tomography_epoch: u32,
    latched_state_root: [u8; 32],
    step1_root: Option<[u8; 32]>,
    step1_tracks: Option<u32>,
    step1_overburden: Option<u32>,
    step1_profile: Option<u16>,
    step2_digest: Option<[u8; 32]>,
    step2_angle: Option<u16>,
    step2_density_res: Option<u16>,
    step2_precision: Option<u16>,
    step2_flux: Option<u16>,
    start_time: Option<Instant>,
}

impl MuonTomographyMeshEngine {
    /// Creates a new engine instance initialized at specified base epoch.
    pub fn new(initial_epoch: u32) -> Self {
        let mut init_buf = Vec::with_capacity(36);
        init_buf.extend_from_slice(DOMAIN_MUON_TOMOGRAPHY_MESH);
        init_buf.extend_from_slice(&initial_epoch.to_be_bytes());
        let initial_root = blake3_hash(&init_buf);
        Self {
            tomography_epoch: initial_epoch,
            latched_state_root: initial_root,
            step1_root: None,
            step1_tracks: None,
            step1_overburden: None,
            step1_profile: None,
            step2_digest: None,
            step2_angle: None,
            step2_density_res: None,
            step2_precision: None,
            step2_flux: None,
            start_time: None,
        }
    }

    /// Step 1: Record atmospheric muon tracks and verify depth overburden attenuation.
    pub fn execute_step1_record_muon_tracks(
        &mut self,
        tomography_profile: u16,
        tracks: &[MuonTrackTrajectoryEntry],
        overburden_mwe: u32,
    ) -> Result<[u8; 32], MuonTomographyMeshError> {
        self.start_time = Some(Instant::now());

        if !(PROFILE_TRANSMISSION_MUOGRAPHY..=PROFILE_DEEP_OCEAN_CHERENKOV_MUON)
            .contains(&tomography_profile)
        {
            return Err(MuonTomographyMeshError::InvalidTomographyProfile(
                tomography_profile,
            ));
        }

        let n = tracks.len();
        if !(MIN_MUON_TRACKS as usize..=MAX_MUON_TRACKS as usize).contains(&n) {
            return Err(MuonTomographyMeshError::InvalidMuonTrackCount {
                count: n,
                min: MIN_MUON_TRACKS,
                max: MAX_MUON_TRACKS,
            });
        }

        if !(MIN_OVERBURDEN_MWE..=MAX_OVERBURDEN_MWE).contains(&overburden_mwe) {
            return Err(MuonTomographyMeshError::OverburdenOutOfRange {
                actual_mwe: overburden_mwe,
                min_mwe: MIN_OVERBURDEN_MWE,
                max_mwe: MAX_OVERBURDEN_MWE,
            });
        }

        // Pairwise Merkle leaf hash construction
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(n);
        for record in tracks {
            let mut leaf_buf = Vec::with_capacity(76);
            leaf_buf.extend_from_slice(DOMAIN_MUON_TOMOGRAPHY_MESH);
            leaf_buf.extend_from_slice(&record.track_index.to_be_bytes());
            leaf_buf.extend_from_slice(&record.zenith_angle_cdeg.to_be_bytes());
            leaf_buf.extend_from_slice(&record.azimuth_angle_cdeg.to_be_bytes());
            leaf_buf.extend_from_slice(&record.estimated_energy_gev.to_be_bytes());
            leaf_buf.extend_from_slice(&record.time_of_flight_ps.to_be_bytes());
            leaf_buf.extend_from_slice(&record.track_digest);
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
        self.step1_tracks = Some(n as u32);
        self.step1_overburden = Some(overburden_mwe);
        self.step1_profile = Some(tomography_profile);

        Ok(root)
    }

    /// Step 2: Resolve multiple Coulomb scattering density tomogram and subterranean geo-fix.
    pub fn execute_step2_resolve_coulomb_tomogram(
        &mut self,
        voxels: &[DensityTomographyVoxelEntry],
        mean_scattering_angle_cdeg: u16,
        density_resolution_permille: u16,
        position_fix_precision_mm: u16,
        cosmic_ray_flux_permille: u16,
    ) -> Result<[u8; 32], MuonTomographyMeshError> {
        if self.step1_root.is_none() {
            return Err(MuonTomographyMeshError::IncompleteFlags(0));
        }

        if !(MIN_MEAN_SCATTERING_ANGLE_CDEG..=MAX_MEAN_SCATTERING_ANGLE_CDEG)
            .contains(&mean_scattering_angle_cdeg)
        {
            return Err(MuonTomographyMeshError::ScatteringAngleOutOfRange {
                actual_cdeg: mean_scattering_angle_cdeg,
                min_cdeg: MIN_MEAN_SCATTERING_ANGLE_CDEG,
                max_cdeg: MAX_MEAN_SCATTERING_ANGLE_CDEG,
            });
        }

        if !(MIN_DENSITY_RESOLUTION_PERMILLE..=MAX_DENSITY_RESOLUTION_PERMILLE)
            .contains(&density_resolution_permille)
        {
            return Err(MuonTomographyMeshError::DensityResolutionOutOfRange {
                actual_permille: density_resolution_permille,
                min_permille: MIN_DENSITY_RESOLUTION_PERMILLE,
                max_permille: MAX_DENSITY_RESOLUTION_PERMILLE,
            });
        }

        if position_fix_precision_mm > MAX_POSITION_FIX_PRECISION_MM {
            return Err(MuonTomographyMeshError::PositionFixPrecisionExceeded {
                actual_mm: position_fix_precision_mm,
                max_mm: MAX_POSITION_FIX_PRECISION_MM,
            });
        }

        if !(MIN_COSMIC_RAY_FLUX_PERMILLE..=MAX_COSMIC_RAY_FLUX_PERMILLE)
            .contains(&cosmic_ray_flux_permille)
        {
            return Err(MuonTomographyMeshError::CosmicRayFluxOutOfRange {
                actual_permille: cosmic_ray_flux_permille,
                min_permille: MIN_COSMIC_RAY_FLUX_PERMILLE,
                max_permille: MAX_COSMIC_RAY_FLUX_PERMILLE,
            });
        }

        let mut digest_buf = Vec::with_capacity(voxels.len() * 50 + 44);
        digest_buf.extend_from_slice(DOMAIN_MUON_TOMOGRAPHY_MESH);
        digest_buf.extend_from_slice(&mean_scattering_angle_cdeg.to_be_bytes());
        digest_buf.extend_from_slice(&density_resolution_permille.to_be_bytes());
        digest_buf.extend_from_slice(&position_fix_precision_mm.to_be_bytes());
        digest_buf.extend_from_slice(&cosmic_ray_flux_permille.to_be_bytes());
        for entry in voxels {
            digest_buf.extend_from_slice(&entry.voxel_id.to_be_bytes());
            digest_buf.extend_from_slice(&entry.coordinate_x_m.to_be_bytes());
            digest_buf.extend_from_slice(&entry.coordinate_y_m.to_be_bytes());
            digest_buf.extend_from_slice(&entry.coordinate_z_m.to_be_bytes());
            digest_buf.extend_from_slice(&entry.density_g_per_cm3_permille.to_be_bytes());
            digest_buf.extend_from_slice(&entry.voxel_digest);
        }

        let digest = blake3_hash(&digest_buf);
        self.step2_digest = Some(digest);
        self.step2_angle = Some(mean_scattering_angle_cdeg);
        self.step2_density_res = Some(density_resolution_permille);
        self.step2_precision = Some(position_fix_precision_mm);
        self.step2_flux = Some(cosmic_ray_flux_permille);

        Ok(digest)
    }

    /// Step 3: Latch post-tomography state root and advance epoch monotonicity.
    pub fn execute_step3_latch_tomography_state(
        &mut self,
        next_epoch: u32,
        surface_node: &[u8; 32],
        subterranean_node: &[u8; 32],
    ) -> Result<
        (
            MuonTomographyMeshDescriptor,
            [u8; MUON_TOMOGRAPHY_MESH_WIRE_LEN],
        ),
        MuonTomographyMeshError,
    > {
        let root = self
            .step1_root
            .ok_or(MuonTomographyMeshError::IncompleteFlags(0))?;
        let tracks = self.step1_tracks.unwrap_or(MIN_MUON_TRACKS);
        let overburden = self.step1_overburden.unwrap_or(500);
        let profile = self.step1_profile.unwrap_or(PROFILE_TRANSMISSION_MUOGRAPHY);
        let digest = self
            .step2_digest
            .ok_or(MuonTomographyMeshError::IncompleteFlags(
                FLAG_MUON_TRACKS_RECORDED,
            ))?;
        let angle = self.step2_angle.unwrap_or(250);
        let density_res = self.step2_density_res.unwrap_or(50);
        let precision = self.step2_precision.unwrap_or(1_200);
        let flux = self.step2_flux.unwrap_or(650);

        if next_epoch <= self.tomography_epoch {
            return Err(MuonTomographyMeshError::NonMonotonicTomographyEpoch {
                current: self.tomography_epoch,
                proposed: next_epoch,
            });
        }

        if surface_node == subterranean_node {
            return Err(MuonTomographyMeshError::IdenticalEndpoints);
        }

        let elapsed_ns = self
            .start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(1_000);

        if elapsed_ns > MAX_MUON_TOMOGRAPHY_LATENCY_NS {
            return Err(MuonTomographyMeshError::LatencySloExceeded {
                elapsed_ns,
                limit_ns: MAX_MUON_TOMOGRAPHY_LATENCY_NS,
            });
        }

        let mut state_buf = [0u8; 192];
        state_buf[0..32].copy_from_slice(&self.latched_state_root);
        state_buf[32..64].copy_from_slice(&root);
        state_buf[64..96].copy_from_slice(&digest);
        state_buf[96..128].copy_from_slice(surface_node);
        state_buf[128..160].copy_from_slice(subterranean_node);
        state_buf[160..164].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[164..166].copy_from_slice(&profile.to_be_bytes());
        state_buf[166..170].copy_from_slice(&overburden.to_be_bytes());
        state_buf[170..172].copy_from_slice(&angle.to_be_bytes());
        state_buf[172..174].copy_from_slice(&precision.to_be_bytes());
        state_buf[174..176].copy_from_slice(&flux.to_be_bytes());
        let new_state_root = blake3_hash(&state_buf);

        let mut desc = MuonTomographyMeshDescriptor {
            magic: MUON_TOMOGRAPHY_MESH_MAGIC,
            version: MUON_TOMOGRAPHY_MESH_VERSION,
            flags: FLAG_ALL_MUON_MESH_STAGES,
            tomography_profile: profile,
            tomography_epoch: next_epoch,
            muon_tracks: tracks,
            overburden_mwe: overburden,
            mean_scattering_angle_cdeg: angle,
            density_resolution_permille: density_res,
            position_fix_precision_mm: precision,
            cosmic_ray_flux_permille: flux,
            execution_latency_ns: elapsed_ns,
            surface_tracker_detector_hgei: *surface_node,
            subterranean_receiver_node_hgei: *subterranean_node,
            muon_track_merkle_root: root,
            scattering_tomogram_digest: digest,
            latched_post_tomography_state_root: new_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();
        let wire = desc.to_wire_bytes();

        self.tomography_epoch = next_epoch;
        self.latched_state_root = new_state_root;

        Ok((desc, wire))
    }

    /// Convenience runner executing the full 3-step lifecycle in one call.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_muon_tomography_mesh(
        &mut self,
        tomography_profile: u16,
        tracks: &[MuonTrackTrajectoryEntry],
        overburden_mwe: u32,
        voxels: &[DensityTomographyVoxelEntry],
        mean_scattering_angle_cdeg: u16,
        density_resolution_permille: u16,
        position_fix_precision_mm: u16,
        cosmic_ray_flux_permille: u16,
        next_epoch: u32,
        surface_node: &[u8; 32],
        subterranean_node: &[u8; 32],
    ) -> Result<
        (
            MuonTomographyMeshDescriptor,
            [u8; MUON_TOMOGRAPHY_MESH_WIRE_LEN],
        ),
        MuonTomographyMeshError,
    > {
        self.execute_step1_record_muon_tracks(tomography_profile, tracks, overburden_mwe)?;
        self.execute_step2_resolve_coulomb_tomogram(
            voxels,
            mean_scattering_angle_cdeg,
            density_resolution_permille,
            position_fix_precision_mm,
            cosmic_ray_flux_permille,
        )?;
        self.execute_step3_latch_tomography_state(next_epoch, surface_node, subterranean_node)
    }

    /// Accessor for current tomography epoch.
    pub fn current_epoch(&self) -> u32 {
        self.tomography_epoch
    }

    /// Accessor for latched tomography state root.
    pub fn latched_state_root(&self) -> [u8; 32] {
        self.latched_state_root
    }
}

/// Helper function to create a test node HGEI.
pub fn make_test_muon_node(id: u8) -> [u8; 32] {
    let mut hgei = [0u8; 32];
    hgei[0] = id;
    hgei[31] = 0xDE; // Deep detector marker
    let node = HgeiV3(hgei);
    *node.as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_mock_tracks(count: usize) -> Vec<MuonTrackTrajectoryEntry> {
        (0..count)
            .map(|i| {
                let mut digest_buf = [0u8; 36];
                digest_buf[0..4].copy_from_slice(&(i as u32).to_be_bytes());
                digest_buf[4..36].fill(0x44);
                MuonTrackTrajectoryEntry {
                    track_index: i as u32,
                    zenith_angle_cdeg: ((i as u16) * 30) % 9000,
                    azimuth_angle_cdeg: ((i as u16) * 120) % 36000,
                    estimated_energy_gev: 50 + (i as u32 % 500),
                    time_of_flight_ps: 15_000 + (i as u32 % 1_000),
                    track_digest: blake3_hash(&digest_buf),
                }
            })
            .collect()
    }

    fn generate_mock_voxels(count: usize) -> Vec<DensityTomographyVoxelEntry> {
        (0..count)
            .map(|i| {
                let mut digest_buf = [0u8; 36];
                digest_buf[0..4].copy_from_slice(&(i as u32).to_be_bytes());
                digest_buf[4..36].fill(0x77);
                DensityTomographyVoxelEntry {
                    voxel_id: i as u32,
                    coordinate_x_m: (i as i32 % 20) * 5,
                    coordinate_y_m: (i as i32 % 20) * 5,
                    coordinate_z_m: -100 - (i as i32 * 10),
                    density_g_per_cm3_permille: 2_650, // Standard granite
                    voxel_digest: blake3_hash(&digest_buf),
                }
            })
            .collect()
    }

    #[test]
    fn test_stage138_muon_tomography_mesh_lifecycle_and_wire_roundtrip() {
        let mut engine = MuonTomographyMeshEngine::new(20);
        let surface = make_test_muon_node(0x10);
        let subterranean = make_test_muon_node(0x20);

        let tracks = generate_mock_tracks(64);
        let voxels = generate_mock_voxels(8);

        let (desc, wire) = engine
            .execute_full_muon_tomography_mesh(
                PROFILE_COULOMB_SCATTERING_DENSITY,
                &tracks,
                750, // 750 m.w.e.
                &voxels,
                320,   // 3.20 deg mean scattering
                25,    // 0.025 g/cm^3
                1_500, // 1.5 m fix precision
                700,   // 70.0% flux
                21,
                &surface,
                &subterranean,
            )
            .expect("Muon tomography mesh lifecycle should succeed");

        assert_eq!(desc.magic, MUON_TOMOGRAPHY_MESH_MAGIC);
        assert_eq!(desc.version, MUON_TOMOGRAPHY_MESH_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_MUON_MESH_STAGES);
        assert_eq!(desc.tomography_epoch, 21);
        assert_eq!(desc.muon_tracks, 64);
        assert_eq!(desc.overburden_mwe, 750);
        assert_eq!(desc.mean_scattering_angle_cdeg, 320);
        assert_eq!(desc.density_resolution_permille, 25);
        assert_eq!(desc.position_fix_precision_mm, 1_500);
        assert_eq!(desc.cosmic_ray_flux_permille, 700);
        assert_eq!(desc.surface_tracker_detector_hgei, surface);
        assert_eq!(desc.subterranean_receiver_node_hgei, subterranean);
        assert!(desc.verify_mac().is_ok());

        // Wire roundtrip
        let decoded =
            MuonTomographyMeshDescriptor::from_wire_bytes(&wire).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage138_muon_tomography_mesh_parameter_bounds_and_overburden_limits() {
        let mut engine = MuonTomographyMeshEngine::new(1);
        let surface = make_test_muon_node(0x01);
        let subterranean = make_test_muon_node(0x02);

        // 1. Invalid track count (< 64)
        let too_few_tracks = generate_mock_tracks(32);
        let voxels = generate_mock_voxels(4);
        let err = engine.execute_full_muon_tomography_mesh(
            PROFILE_TRANSMISSION_MUOGRAPHY,
            &too_few_tracks,
            500,
            &voxels,
            100,
            50,
            2_000,
            800,
            2,
            &surface,
            &subterranean,
        );
        assert!(matches!(
            err,
            Err(MuonTomographyMeshError::InvalidMuonTrackCount { .. })
        ));

        // 2. Overburden out of range (> 10,000 m.w.e.)
        let valid_tracks = generate_mock_tracks(64);
        let err = engine.execute_step1_record_muon_tracks(
            PROFILE_TRANSMISSION_MUOGRAPHY,
            &valid_tracks,
            12_000,
        );
        assert!(matches!(
            err,
            Err(MuonTomographyMeshError::OverburdenOutOfRange { .. })
        ));

        // 3. Position fix precision exceeded (> 10,000 mm)
        engine
            .execute_step1_record_muon_tracks(
                PROFILE_BOREHOLE_SCINTILLATOR_ARRAY,
                &valid_tracks,
                1_000,
            )
            .unwrap();
        let err = engine.execute_step2_resolve_coulomb_tomogram(
            &voxels, 200, 50, 12_000, // 12 m > 10 m threshold
            600,
        );
        assert!(matches!(
            err,
            Err(MuonTomographyMeshError::PositionFixPrecisionExceeded { .. })
        ));

        // 4. Identical endpoints rejection
        engine
            .execute_step2_resolve_coulomb_tomogram(&voxels, 200, 50, 3_000, 600)
            .unwrap();
        let err = engine.execute_step3_latch_tomography_state(2, &surface, &surface);
        assert!(matches!(
            err,
            Err(MuonTomographyMeshError::IdenticalEndpoints)
        ));

        // 5. Non-monotonic epoch rejection
        let err = engine.execute_step3_latch_tomography_state(1, &surface, &subterranean);
        assert!(matches!(
            err,
            Err(MuonTomographyMeshError::NonMonotonicTomographyEpoch { .. })
        ));
    }

    #[test]
    fn test_stage138_muon_tomography_mesh_tamper_matrix() {
        let mut engine = MuonTomographyMeshEngine::new(5);
        let surface = make_test_muon_node(0x05);
        let subterranean = make_test_muon_node(0x06);
        let tracks = generate_mock_tracks(64);
        let voxels = generate_mock_voxels(4);

        let (_, wire) = engine
            .execute_full_muon_tomography_mesh(
                PROFILE_DEEP_OCEAN_CHERENKOV_MUON,
                &tracks,
                3_000,
                &voxels,
                450,
                100,
                2_500,
                500,
                6,
                &surface,
                &subterranean,
            )
            .unwrap();

        let tamper_offsets = [
            0, 1, 2, 3, // Magic bytes
            4, // Version byte
            5, // Flags byte
            6, 7, // Profile
            8, 11, // Epoch
            12, 15, // Tracks count
            16, 19, // Overburden
            20, 21, // Scattering angle
            22, 23, // Density resolution
            24, 25, // Position fix precision
            26, 27, // Cosmic ray flux
            36, 67, // Surface node HGEI
            68, 99, // Subterranean node HGEI
            100, 131, // Merkle root
            132, 163, // Tomogram digest
            164, 195, // State root
            196, 207, // Reserved
            208, 239, // MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xAA;
            let res = MuonTomographyMeshDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tampering at wire offset {offset} must be rejected"
            );
        }
    }
}
