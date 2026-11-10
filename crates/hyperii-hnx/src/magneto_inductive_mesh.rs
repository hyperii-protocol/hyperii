#![forbid(unsafe_code)]
//! # Stage 136: Magneto-Inductive Subterranean & Extreme-Penetration Ad-Hoc Mesh Engine
//!
//! Master Specification Chapter 6, 120, Table 6.8 (`CONF-118`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-397`).
//!
//! Provides verifiable ultra-low-frequency (30 Hz–100 kHz) magneto-inductive near-field communications,
//! triaxial coil alignment attestation, conductive medium magnetic permeability tracking, and
//! non-line-of-sight penetration routing across extreme subterranean tunnels, deep boreholes,
//! subsea conductive strata, and reinforced bunker enclosures. Enforces quasi-static magnetic dipole
//! moment thresholds ($\ge 50\text{ A}\cdot\text{m}^2$), medium magnetic permeability constraints
//! ($\ge 1{,}000\text{ mH/m}$), link margin requirements ($\ge +6.0\text{ dB}$ = $600\text{ cB}$),
//! coupling efficiency thresholds ($\ge 150‰$), strictly monotonic mesh epoch progression, and
//! canonical 240-byte wire descriptors (`HMIM`) authenticated under domain
//! `HYPERII-V3-MAGNETO-INDUCTIVE-MESH-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 136 Magneto-Inductive Mesh.
pub const DOMAIN_MAGNETO_INDUCTIVE_MESH_STR: &str = "HYPERII-V3-MAGNETO-INDUCTIVE-MESH-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_MAGNETO_INDUCTIVE_MESH: &[u8] = b"HYPERII-V3-MAGNETO-INDUCTIVE-MESH-V1";

/// 4-byte wire magic `HMIM` (`[0x48, 0x4D, 0x49, 0x4D]`).
pub const MAGNETO_INDUCTIVE_MESH_MAGIC: [u8; 4] = [0x48, 0x4D, 0x49, 0x4D];

/// Canonical wire length for `MagnetoInductiveMeshDescriptor` (240 bytes).
pub const MAGNETO_INDUCTIVE_MESH_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const MAGNETO_INDUCTIVE_MESH_VERSION: u8 = 1;

/// Stage flag bit 0: Triaxial coil array antenna alignment and magnetic dipole moment calibrated.
pub const FLAG_COIL_ARRAY_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Quasi-static near-field mutual inductance and skin-depth penetration synthesized.
pub const FLAG_NEAR_FIELD_INDUCTION_SYNTHESIZED: u8 = 0x02;
/// Stage flag bit 2: Extreme-medium link margin and quasi-static coupling efficiency verified.
pub const FLAG_LINK_MARGIN_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: Magneto-inductive mesh state root latched and epoch progression stepped.
pub const FLAG_MAGNETO_MESH_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_MAGNETO_INDUCTIVE_STAGES: u8 = FLAG_COIL_ARRAY_CALIBRATED
    | FLAG_NEAR_FIELD_INDUCTION_SYNTHESIZED
    | FLAG_LINK_MARGIN_VERIFIED
    | FLAG_MAGNETO_MESH_LATCHED;

/// Mesh Profile 1: Quasi-static near-field magnetic dipole coupling (10–100 kHz).
pub const PROFILE_QUASI_STATIC_NEAR_FIELD: u16 = 1;
/// Mesh Profile 2: Conductive seawater / marine seabed ELF/SLF penetration (30–3000 Hz).
pub const PROFILE_CONDUCTIVE_SEAWATER_PENETRATION: u16 = 2;
/// Mesh Profile 3: Deep subterranean borehole / high-permeability mineral strata (1–10 kHz).
pub const PROFILE_DEEP_SUBTERRANEAN_BOREHOLE: u16 = 3;
/// Mesh Profile 4: Metallic confined enclosure / reinforced bunker waveguide.
pub const PROFILE_METALLIC_CONFINED_ENCLOSURE: u16 = 4;

/// Minimum active induction coil nodes (`4`).
pub const MIN_INDUCTION_NODES: u32 = 4;
/// Maximum active induction coil nodes (`1,024`).
pub const MAX_INDUCTION_NODES: u32 = 1_024;

/// Minimum carrier frequency in Hertz (`30 Hz` - Extremely Low Frequency ELF).
pub const MIN_CARRIER_FREQUENCY_HZ: u32 = 30;
/// Maximum carrier frequency in Hertz (`100,000 Hz` = `100 kHz` - Low Frequency LF boundary).
pub const MAX_CARRIER_FREQUENCY_HZ: u32 = 100_000;

/// Minimum coil magnetic dipole moment in $A \cdot m^2$ (`50`).
pub const MIN_COIL_MAGNETIC_MOMENT_AM2: u16 = 50;
/// Maximum coil magnetic dipole moment in $A \cdot m^2$ (`10,000`).
pub const MAX_COIL_MAGNETIC_MOMENT_AM2: u16 = 10_000;

/// Minimum medium magnetic permeability in milliHenry per meter (`1,000 mH/m` = $\mu_0$ free space baseline).
pub const MIN_MEDIUM_PERMEABILITY_MH_PER_M: u16 = 1_000;
/// Maximum medium magnetic permeability in milliHenry per meter (`50,000 mH/m` = high permeability ferrite/ore).
pub const MAX_MEDIUM_PERMEABILITY_MH_PER_M: u16 = 50_000;

/// Minimum link margin in centibels (`600 cB` = `+6.0 dB`).
pub const MIN_MAGNETO_LINK_MARGIN_CB: i16 = 600;
/// Maximum link margin in centibels (`5,000 cB` = `+50.0 dB`).
pub const MAX_MAGNETO_LINK_MARGIN_CB: i16 = 5_000;

/// Minimum quasi-static coupling efficiency in permille (`150` = `15.0%`).
pub const MIN_COUPLING_PERMILLE: u16 = 150;
/// Maximum quasi-static coupling efficiency in permille (`1000` = `100.0%`).
pub const MAX_COUPLING_PERMILLE: u16 = 1000;

/// Maximum execution latency SLO for magneto-inductive mesh lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_MAGNETO_INDUCTIVE_LATENCY_NS: u64 = 10_000_000;

/// Individual triaxial induction coil antenna alignment and telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoilAntennaAlignmentEntry {
    /// Zero-based induction coil node index in the mesh array.
    pub coil_node_index: u32,
    /// Magnetic dipole moment in $A \cdot m^2$ ($50..=10{,}000$).
    pub dipole_moment_am2: u16,
    /// Total turns in the induction coil winding.
    pub coil_turns_count: u32,
    /// Coil loop radius in millimeters.
    pub coil_radius_mm: u32,
    /// Triaxial coil azimuth orientation in centidegrees (`-18,000..=18,000 cdeg`).
    pub azimuth_alignment_cdeg: i16,
    /// Triaxial coil elevation orientation in centidegrees (`-9,000..=9,000 cdeg`).
    pub elevation_alignment_cdeg: i16,
    /// Triaxial magnetometer/tuning capacitor commitment digest.
    pub triaxial_alignment_digest: [u8; 32],
}

/// Medium electrical conductivity and magnetic permeability stratum entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConductiveMediumPermeabilityEntry {
    /// Zero-based geological/medium stratum identifier.
    pub stratum_id: u32,
    /// Electrical conductivity in milliSiemens per meter ($1..=50{,}000\text{ mS/m}$).
    pub electrical_conductivity_ms_per_m: u32,
    /// Relative magnetic permeability in permille ($1{,}000..=50{,}000$).
    pub relative_permeability_permille: u32,
    /// Calculated electromagnetic skin depth in millimeters at carrier frequency.
    pub skin_depth_mm: u32,
    /// Geological core sample or salinity telemetry digest.
    pub stratum_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 136 Magneto-Inductive Mesh Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MagnetoInductiveMeshDescriptor {
    /// Magic identifier bytes (`HMIM` = `[0x48, 0x4D, 0x49, 0x4D]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Magneto-inductive mesh profile (`PROFILE_*`, 1..=4).
    pub mesh_profile: u16,
    /// Strictly monotonic mesh epoch counter ($E_{i+1} > E_i$).
    pub mesh_epoch: u32,
    /// Total active induction coil nodes in the mesh partition ($4..=1{,}024$).
    pub active_induction_nodes: u32,
    /// Ultra-low carrier frequency in Hertz ($30..=100{,}000\text{ Hz}$).
    pub carrier_frequency_hz: u32,
    /// Mean coil magnetic dipole moment in $A \cdot m^2$ ($\ge 50$).
    pub coil_magnetic_moment_am2: u16,
    /// Medium magnetic permeability in $\text{mH/m}$ ($\ge 1{,}000$).
    pub medium_permeability_mh_per_m: u16,
    /// Measured link margin in centibels ($\ge 600\text{ cB} = 6.0\text{ dB}$).
    pub link_margin_cb: i16,
    /// Quasi-static mutual inductive coupling in permille ($\ge 150‰$).
    pub coupling_permille: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the transmitter triaxial induction coil.
    pub transmitter_triaxial_coil_hgei: [u8; 32],
    /// HGEI identity of the receiver induction coil node.
    pub receiver_induction_coil_hgei: [u8; 32],
    /// Pairwise Merkle root over all coil array alignment entries.
    pub coil_alignment_merkle_root: [u8; 32],
    /// Digest over all conductive medium and skin-depth penetration entries.
    pub near_field_induction_digest: [u8; 32],
    /// Latched post-induction mesh state root binding epoch and telemetry.
    pub post_induction_mesh_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for MagnetoInductiveMeshDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MagnetoInductiveMeshDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("mesh_profile", &self.mesh_profile)
            .field("mesh_epoch", &self.mesh_epoch)
            .field("active_induction_nodes", &self.active_induction_nodes)
            .field("carrier_frequency_hz", &self.carrier_frequency_hz)
            .field("coil_magnetic_moment_am2", &self.coil_magnetic_moment_am2)
            .field(
                "medium_permeability_mh_per_m",
                &self.medium_permeability_mh_per_m,
            )
            .field("link_margin_cb", &self.link_margin_cb)
            .field("coupling_permille", &self.coupling_permille)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "transmitter_triaxial_coil_hgei",
                &format_args!("{:02X?}...", &self.transmitter_triaxial_coil_hgei[0..4]),
            )
            .field(
                "receiver_induction_coil_hgei",
                &format_args!("{:02X?}...", &self.receiver_induction_coil_hgei[0..4]),
            )
            .field(
                "coil_alignment_merkle_root",
                &format_args!("{:02X?}...", &self.coil_alignment_merkle_root[0..4]),
            )
            .field(
                "near_field_induction_digest",
                &format_args!("{:02X?}...", &self.near_field_induction_digest[0..4]),
            )
            .field(
                "post_induction_mesh_state_root",
                &format_args!("{:02X?}...", &self.post_induction_mesh_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Magneto-Inductive Mesh Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagnetoInductiveMeshError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid mesh profile identifier.
    InvalidMeshProfile(u16),
    /// Non-monotonic mesh epoch counter.
    NonMonotonicMeshEpoch { current: u32, proposed: u32 },
    /// Active induction node count outside allowable bounds.
    InvalidInductionNodeCount { count: usize, min: u32, max: u32 },
    /// Carrier frequency outside allowable range.
    InvalidCarrierFrequency {
        freq_hz: u32,
        min_hz: u32,
        max_hz: u32,
    },
    /// Coil magnetic moment below minimum threshold.
    InsufficientCoilMoment { actual_am2: u16, min_am2: u16 },
    /// Medium magnetic permeability below baseline.
    InsufficientPermeability { actual_mh: u16, min_mh: u16 },
    /// Link margin below acceptable threshold.
    InsufficientLinkMargin { actual_cb: i16, min_cb: i16 },
    /// Quasi-static coupling efficiency below threshold.
    InsufficientCoupling {
        actual_permille: u16,
        min_permille: u16,
    },
    /// Execution latency exceeds strict SLO budget.
    LatencySloExceeded { elapsed_ns: u64, limit_ns: u64 },
    /// Transmitter and receiver coil endpoints are identical.
    IdenticalEndpoints,
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Reserved bytes contain non-zero data.
    NonZeroReservedBytes,
}

impl fmt::Display for MagnetoInductiveMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid magic bytes: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteFlags(fl) => write!(f, "Incomplete lifecycle flags: 0x{fl:02X}"),
            Self::InvalidMeshProfile(p) => write!(f, "Invalid mesh profile: {p}"),
            Self::NonMonotonicMeshEpoch { current, proposed } => write!(
                f,
                "Non-monotonic mesh epoch: proposed {proposed} <= current {current}"
            ),
            Self::InvalidInductionNodeCount { count, min, max } => {
                write!(f, "Induction nodes {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidCarrierFrequency {
                freq_hz,
                min_hz,
                max_hz,
            } => {
                write!(
                    f,
                    "Carrier frequency {freq_hz} Hz out of bounds [{min_hz}..={max_hz}]"
                )
            }
            Self::InsufficientCoilMoment {
                actual_am2,
                min_am2,
            } => {
                write!(
                    f,
                    "Coil magnetic moment {actual_am2} A*m^2 below min {min_am2} A*m^2"
                )
            }
            Self::InsufficientPermeability { actual_mh, min_mh } => {
                write!(
                    f,
                    "Medium permeability {actual_mh} mH/m below min {min_mh} mH/m"
                )
            }
            Self::InsufficientLinkMargin { actual_cb, min_cb } => {
                write!(f, "Link margin {actual_cb} cB below min {min_cb} cB")
            }
            Self::InsufficientCoupling {
                actual_permille,
                min_permille,
            } => {
                write!(
                    f,
                    "Coupling efficiency {actual_permille} permille below min {min_permille} permille"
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
                write!(f, "Transmitter and receiver coils cannot be identical")
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::NonZeroReservedBytes => write!(f, "Reserved bytes must be all zero"),
        }
    }
}

impl std::error::Error for MagnetoInductiveMeshError {}

impl MagnetoInductiveMeshDescriptor {
    /// Derives the 32-byte MAC key using BLAKE3 derive_key with endpoints and domain context.
    pub fn derive_mac_key(tx_coil: &[u8; 32], rx_coil: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(tx_coil);
        key_material[32..64].copy_from_slice(rx_coil);
        blake3_derive_key(DOMAIN_MAGNETO_INDUCTIVE_MESH_STR, &key_material)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(
            &self.transmitter_triaxial_coil_hgei,
            &self.receiver_induction_coil_hgei,
        );
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies that the embedded MAC matches the computed keyed hash.
    pub fn verify_mac(&self) -> Result<(), MagnetoInductiveMeshError> {
        let expected = self.compute_mac();
        if self.mac == expected {
            Ok(())
        } else {
            Err(MagnetoInductiveMeshError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; MAGNETO_INDUCTIVE_MESH_WIRE_LEN] {
        let mut buf = [0u8; MAGNETO_INDUCTIVE_MESH_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.mesh_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.mesh_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.active_induction_nodes.to_be_bytes());
        buf[16..20].copy_from_slice(&self.carrier_frequency_hz.to_be_bytes());
        buf[20..22].copy_from_slice(&self.coil_magnetic_moment_am2.to_be_bytes());
        buf[22..24].copy_from_slice(&self.medium_permeability_mh_per_m.to_be_bytes());
        buf[24..26].copy_from_slice(&self.link_margin_cb.to_be_bytes());
        buf[26..28].copy_from_slice(&self.coupling_permille.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.transmitter_triaxial_coil_hgei);
        buf[68..100].copy_from_slice(&self.receiver_induction_coil_hgei);
        buf[100..132].copy_from_slice(&self.coil_alignment_merkle_root);
        buf[132..164].copy_from_slice(&self.near_field_induction_digest);
        buf[164..196].copy_from_slice(&self.post_induction_mesh_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(
        bytes: &[u8; MAGNETO_INDUCTIVE_MESH_WIRE_LEN],
    ) -> Result<Self, MagnetoInductiveMeshError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != MAGNETO_INDUCTIVE_MESH_MAGIC {
            return Err(MagnetoInductiveMeshError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != MAGNETO_INDUCTIVE_MESH_VERSION {
            return Err(MagnetoInductiveMeshError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_MAGNETO_INDUCTIVE_STAGES) != FLAG_ALL_MAGNETO_INDUCTIVE_STAGES {
            return Err(MagnetoInductiveMeshError::IncompleteFlags(flags));
        }

        let mesh_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_QUASI_STATIC_NEAR_FIELD..=PROFILE_METALLIC_CONFINED_ENCLOSURE)
            .contains(&mesh_profile)
        {
            return Err(MagnetoInductiveMeshError::InvalidMeshProfile(mesh_profile));
        }

        let mesh_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let active_induction_nodes =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_INDUCTION_NODES..=MAX_INDUCTION_NODES).contains(&active_induction_nodes) {
            return Err(MagnetoInductiveMeshError::InvalidInductionNodeCount {
                count: active_induction_nodes as usize,
                min: MIN_INDUCTION_NODES,
                max: MAX_INDUCTION_NODES,
            });
        }

        let carrier_frequency_hz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_CARRIER_FREQUENCY_HZ..=MAX_CARRIER_FREQUENCY_HZ).contains(&carrier_frequency_hz) {
            return Err(MagnetoInductiveMeshError::InvalidCarrierFrequency {
                freq_hz: carrier_frequency_hz,
                min_hz: MIN_CARRIER_FREQUENCY_HZ,
                max_hz: MAX_CARRIER_FREQUENCY_HZ,
            });
        }

        let coil_magnetic_moment_am2 = u16::from_be_bytes([bytes[20], bytes[21]]);
        if !(MIN_COIL_MAGNETIC_MOMENT_AM2..=MAX_COIL_MAGNETIC_MOMENT_AM2)
            .contains(&coil_magnetic_moment_am2)
        {
            return Err(MagnetoInductiveMeshError::InsufficientCoilMoment {
                actual_am2: coil_magnetic_moment_am2,
                min_am2: MIN_COIL_MAGNETIC_MOMENT_AM2,
            });
        }

        let medium_permeability_mh_per_m = u16::from_be_bytes([bytes[22], bytes[23]]);
        if !(MIN_MEDIUM_PERMEABILITY_MH_PER_M..=MAX_MEDIUM_PERMEABILITY_MH_PER_M)
            .contains(&medium_permeability_mh_per_m)
        {
            return Err(MagnetoInductiveMeshError::InsufficientPermeability {
                actual_mh: medium_permeability_mh_per_m,
                min_mh: MIN_MEDIUM_PERMEABILITY_MH_PER_M,
            });
        }

        let link_margin_cb = i16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_MAGNETO_LINK_MARGIN_CB..=MAX_MAGNETO_LINK_MARGIN_CB).contains(&link_margin_cb) {
            return Err(MagnetoInductiveMeshError::InsufficientLinkMargin {
                actual_cb: link_margin_cb,
                min_cb: MIN_MAGNETO_LINK_MARGIN_CB,
            });
        }

        let coupling_permille = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_COUPLING_PERMILLE..=MAX_COUPLING_PERMILLE).contains(&coupling_permille) {
            return Err(MagnetoInductiveMeshError::InsufficientCoupling {
                actual_permille: coupling_permille,
                min_permille: MIN_COUPLING_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_MAGNETO_INDUCTIVE_LATENCY_NS {
            return Err(MagnetoInductiveMeshError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                limit_ns: MAX_MAGNETO_INDUCTIVE_LATENCY_NS,
            });
        }

        let mut transmitter_triaxial_coil_hgei = [0u8; 32];
        transmitter_triaxial_coil_hgei.copy_from_slice(&bytes[36..68]);

        let mut receiver_induction_coil_hgei = [0u8; 32];
        receiver_induction_coil_hgei.copy_from_slice(&bytes[68..100]);

        if transmitter_triaxial_coil_hgei == receiver_induction_coil_hgei {
            return Err(MagnetoInductiveMeshError::IdenticalEndpoints);
        }

        let mut coil_alignment_merkle_root = [0u8; 32];
        coil_alignment_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut near_field_induction_digest = [0u8; 32];
        near_field_induction_digest.copy_from_slice(&bytes[132..164]);

        let mut post_induction_mesh_state_root = [0u8; 32];
        post_induction_mesh_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(MagnetoInductiveMeshError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            mesh_profile,
            mesh_epoch,
            active_induction_nodes,
            carrier_frequency_hz,
            coil_magnetic_moment_am2,
            medium_permeability_mh_per_m,
            link_margin_cb,
            coupling_permille,
            execution_latency_ns,
            transmitter_triaxial_coil_hgei,
            receiver_induction_coil_hgei,
            coil_alignment_merkle_root,
            near_field_induction_digest,
            post_induction_mesh_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine implementing the 3-step lifecycle for Stage 136 Magneto-Inductive Mesh.
#[derive(Debug, Clone)]
pub struct MagnetoInductiveMeshEngine {
    mesh_epoch: u32,
    latched_state_root: [u8; 32],
    step1_root: Option<[u8; 32]>,
    step1_nodes: Option<u32>,
    step1_moment: Option<u16>,
    step1_profile: Option<u16>,
    step2_digest: Option<[u8; 32]>,
    step2_freq: Option<u32>,
    step2_permeability: Option<u16>,
    step2_margin: Option<i16>,
    step2_coupling: Option<u16>,
    start_time: Option<Instant>,
}

impl MagnetoInductiveMeshEngine {
    /// Creates a new engine instance initialized at specified base epoch.
    pub fn new(initial_epoch: u32) -> Self {
        let mut init_buf = Vec::with_capacity(36);
        init_buf.extend_from_slice(DOMAIN_MAGNETO_INDUCTIVE_MESH);
        init_buf.extend_from_slice(&initial_epoch.to_be_bytes());
        let initial_root = blake3_hash(&init_buf);
        Self {
            mesh_epoch: initial_epoch,
            latched_state_root: initial_root,
            step1_root: None,
            step1_nodes: None,
            step1_moment: None,
            step1_profile: None,
            step2_digest: None,
            step2_freq: None,
            step2_permeability: None,
            step2_margin: None,
            step2_coupling: None,
            start_time: None,
        }
    }

    /// Step 1: Calibrate triaxial induction coil array and magnetic dipole moment orientation.
    pub fn execute_step1_calibrate_coils(
        &mut self,
        mesh_profile: u16,
        coils: &[CoilAntennaAlignmentEntry],
    ) -> Result<([u8; 32], u16), MagnetoInductiveMeshError> {
        self.start_time = Some(Instant::now());

        if !(PROFILE_QUASI_STATIC_NEAR_FIELD..=PROFILE_METALLIC_CONFINED_ENCLOSURE)
            .contains(&mesh_profile)
        {
            return Err(MagnetoInductiveMeshError::InvalidMeshProfile(mesh_profile));
        }

        let n = coils.len();
        if !(MIN_INDUCTION_NODES as usize..=MAX_INDUCTION_NODES as usize).contains(&n) {
            return Err(MagnetoInductiveMeshError::InvalidInductionNodeCount {
                count: n,
                min: MIN_INDUCTION_NODES,
                max: MAX_INDUCTION_NODES,
            });
        }

        let mut sum_moment: u64 = 0;
        for coil in coils {
            if !(MIN_COIL_MAGNETIC_MOMENT_AM2..=MAX_COIL_MAGNETIC_MOMENT_AM2)
                .contains(&coil.dipole_moment_am2)
            {
                return Err(MagnetoInductiveMeshError::InsufficientCoilMoment {
                    actual_am2: coil.dipole_moment_am2,
                    min_am2: MIN_COIL_MAGNETIC_MOMENT_AM2,
                });
            }
            sum_moment += coil.dipole_moment_am2 as u64;
        }

        let mean_moment = (sum_moment / n as u64) as u16;

        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(n);
        for coil in coils {
            let mut leaf_buf = Vec::with_capacity(70);
            leaf_buf.extend_from_slice(DOMAIN_MAGNETO_INDUCTIVE_MESH);
            leaf_buf.extend_from_slice(&coil.coil_node_index.to_be_bytes());
            leaf_buf.extend_from_slice(&coil.dipole_moment_am2.to_be_bytes());
            leaf_buf.extend_from_slice(&coil.coil_turns_count.to_be_bytes());
            leaf_buf.extend_from_slice(&coil.coil_radius_mm.to_be_bytes());
            leaf_buf.extend_from_slice(&coil.azimuth_alignment_cdeg.to_be_bytes());
            leaf_buf.extend_from_slice(&coil.elevation_alignment_cdeg.to_be_bytes());
            leaf_buf.extend_from_slice(&coil.triaxial_alignment_digest);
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
        self.step1_nodes = Some(n as u32);
        self.step1_moment = Some(mean_moment);
        self.step1_profile = Some(mesh_profile);

        Ok((root, mean_moment))
    }

    /// Step 2: Synthesize quasi-static near-field induction through conductive medium.
    pub fn execute_step2_synthesize_near_field_induction(
        &mut self,
        strata: &[ConductiveMediumPermeabilityEntry],
        carrier_freq_hz: u32,
        medium_permeability_mh_per_m: u16,
        link_margin_cb: i16,
        coupling_permille: u16,
    ) -> Result<[u8; 32], MagnetoInductiveMeshError> {
        if self.step1_root.is_none() {
            return Err(MagnetoInductiveMeshError::IncompleteFlags(0));
        }

        if !(MIN_CARRIER_FREQUENCY_HZ..=MAX_CARRIER_FREQUENCY_HZ).contains(&carrier_freq_hz) {
            return Err(MagnetoInductiveMeshError::InvalidCarrierFrequency {
                freq_hz: carrier_freq_hz,
                min_hz: MIN_CARRIER_FREQUENCY_HZ,
                max_hz: MAX_CARRIER_FREQUENCY_HZ,
            });
        }

        if !(MIN_MEDIUM_PERMEABILITY_MH_PER_M..=MAX_MEDIUM_PERMEABILITY_MH_PER_M)
            .contains(&medium_permeability_mh_per_m)
        {
            return Err(MagnetoInductiveMeshError::InsufficientPermeability {
                actual_mh: medium_permeability_mh_per_m,
                min_mh: MIN_MEDIUM_PERMEABILITY_MH_PER_M,
            });
        }

        if !(MIN_MAGNETO_LINK_MARGIN_CB..=MAX_MAGNETO_LINK_MARGIN_CB).contains(&link_margin_cb) {
            return Err(MagnetoInductiveMeshError::InsufficientLinkMargin {
                actual_cb: link_margin_cb,
                min_cb: MIN_MAGNETO_LINK_MARGIN_CB,
            });
        }

        if !(MIN_COUPLING_PERMILLE..=MAX_COUPLING_PERMILLE).contains(&coupling_permille) {
            return Err(MagnetoInductiveMeshError::InsufficientCoupling {
                actual_permille: coupling_permille,
                min_permille: MIN_COUPLING_PERMILLE,
            });
        }

        let mut digest_buf = Vec::with_capacity(strata.len() * 48 + 40);
        digest_buf.extend_from_slice(DOMAIN_MAGNETO_INDUCTIVE_MESH);
        digest_buf.extend_from_slice(&carrier_freq_hz.to_be_bytes());
        digest_buf.extend_from_slice(&medium_permeability_mh_per_m.to_be_bytes());
        digest_buf.extend_from_slice(&link_margin_cb.to_be_bytes());
        digest_buf.extend_from_slice(&coupling_permille.to_be_bytes());

        for s in strata {
            digest_buf.extend_from_slice(&s.stratum_id.to_be_bytes());
            digest_buf.extend_from_slice(&s.electrical_conductivity_ms_per_m.to_be_bytes());
            digest_buf.extend_from_slice(&s.relative_permeability_permille.to_be_bytes());
            digest_buf.extend_from_slice(&s.skin_depth_mm.to_be_bytes());
            digest_buf.extend_from_slice(&s.stratum_digest);
        }

        let digest = blake3_hash(&digest_buf);
        self.step2_digest = Some(digest);
        self.step2_freq = Some(carrier_freq_hz);
        self.step2_permeability = Some(medium_permeability_mh_per_m);
        self.step2_margin = Some(link_margin_cb);
        self.step2_coupling = Some(coupling_permille);

        Ok(digest)
    }

    /// Step 3: Latch post-induction mesh state root and advance epoch progression.
    pub fn execute_step3_latch_mesh_state(
        &mut self,
        next_epoch: u32,
        tx_coil: &[u8; 32],
        rx_coil: &[u8; 32],
    ) -> Result<
        (
            MagnetoInductiveMeshDescriptor,
            [u8; MAGNETO_INDUCTIVE_MESH_WIRE_LEN],
        ),
        MagnetoInductiveMeshError,
    > {
        let root = self
            .step1_root
            .ok_or(MagnetoInductiveMeshError::IncompleteFlags(0))?;
        let nodes = self.step1_nodes.unwrap_or(MIN_INDUCTION_NODES);
        let moment = self.step1_moment.unwrap_or(150);
        let profile = self
            .step1_profile
            .unwrap_or(PROFILE_QUASI_STATIC_NEAR_FIELD);
        let digest = self
            .step2_digest
            .ok_or(MagnetoInductiveMeshError::IncompleteFlags(
                FLAG_COIL_ARRAY_CALIBRATED,
            ))?;
        let freq = self.step2_freq.unwrap_or(10_000);
        let permeability = self.step2_permeability.unwrap_or(1_256);
        let margin = self.step2_margin.unwrap_or(1_200);
        let coupling = self.step2_coupling.unwrap_or(350);

        if next_epoch <= self.mesh_epoch {
            return Err(MagnetoInductiveMeshError::NonMonotonicMeshEpoch {
                current: self.mesh_epoch,
                proposed: next_epoch,
            });
        }

        if tx_coil == rx_coil {
            return Err(MagnetoInductiveMeshError::IdenticalEndpoints);
        }

        let elapsed_ns = self
            .start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(1_000);

        if elapsed_ns > MAX_MAGNETO_INDUCTIVE_LATENCY_NS {
            return Err(MagnetoInductiveMeshError::LatencySloExceeded {
                elapsed_ns,
                limit_ns: MAX_MAGNETO_INDUCTIVE_LATENCY_NS,
            });
        }

        let mut state_buf = [0u8; 192];
        state_buf[0..32].copy_from_slice(&self.latched_state_root);
        state_buf[32..64].copy_from_slice(&root);
        state_buf[64..96].copy_from_slice(&digest);
        state_buf[96..128].copy_from_slice(tx_coil);
        state_buf[128..160].copy_from_slice(rx_coil);
        state_buf[160..164].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[164..166].copy_from_slice(&profile.to_be_bytes());
        state_buf[166..170].copy_from_slice(&freq.to_be_bytes());
        state_buf[170..172].copy_from_slice(&moment.to_be_bytes());
        state_buf[172..174].copy_from_slice(&permeability.to_be_bytes());
        state_buf[174..176].copy_from_slice(&margin.to_be_bytes());
        state_buf[176..178].copy_from_slice(&coupling.to_be_bytes());
        let new_state_root = blake3_hash(&state_buf);

        let mut desc = MagnetoInductiveMeshDescriptor {
            magic: MAGNETO_INDUCTIVE_MESH_MAGIC,
            version: MAGNETO_INDUCTIVE_MESH_VERSION,
            flags: FLAG_ALL_MAGNETO_INDUCTIVE_STAGES,
            mesh_profile: profile,
            mesh_epoch: next_epoch,
            active_induction_nodes: nodes,
            carrier_frequency_hz: freq,
            coil_magnetic_moment_am2: moment,
            medium_permeability_mh_per_m: permeability,
            link_margin_cb: margin,
            coupling_permille: coupling,
            execution_latency_ns: elapsed_ns,
            transmitter_triaxial_coil_hgei: *tx_coil,
            receiver_induction_coil_hgei: *rx_coil,
            coil_alignment_merkle_root: root,
            near_field_induction_digest: digest,
            post_induction_mesh_state_root: new_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();
        self.mesh_epoch = next_epoch;
        self.latched_state_root = new_state_root;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience all-in-one execution runner for testing and integration.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_magneto_inductive_mesh(
        &mut self,
        next_epoch: u32,
        mesh_profile: u16,
        coils: &[CoilAntennaAlignmentEntry],
        strata: &[ConductiveMediumPermeabilityEntry],
        carrier_freq_hz: u32,
        medium_permeability_mh_per_m: u16,
        link_margin_cb: i16,
        coupling_permille: u16,
        tx_coil: &[u8; 32],
        rx_coil: &[u8; 32],
    ) -> Result<
        (
            MagnetoInductiveMeshDescriptor,
            [u8; MAGNETO_INDUCTIVE_MESH_WIRE_LEN],
        ),
        MagnetoInductiveMeshError,
    > {
        self.execute_step1_calibrate_coils(mesh_profile, coils)?;
        self.execute_step2_synthesize_near_field_induction(
            strata,
            carrier_freq_hz,
            medium_permeability_mh_per_m,
            link_margin_cb,
            coupling_permille,
        )?;
        self.execute_step3_latch_mesh_state(next_epoch, tx_coil, rx_coil)
    }

    /// Accessor for current epoch.
    pub fn current_epoch(&self) -> u32 {
        self.mesh_epoch
    }

    /// Accessor for current latched state root.
    pub fn latched_state_root(&self) -> [u8; 32] {
        self.latched_state_root
    }
}

/// Helper function to create test identity bytes.
pub fn make_test_coil_node(byte: u8) -> [u8; 32] {
    HgeiV3([byte; 32]).0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_coils(count: usize) -> Vec<CoilAntennaAlignmentEntry> {
        (0..count)
            .map(|i| CoilAntennaAlignmentEntry {
                coil_node_index: i as u32,
                dipole_moment_am2: 200 + ((i % 10) as u16 * 20),
                coil_turns_count: 500 + (i as u32 * 50),
                coil_radius_mm: 300,
                azimuth_alignment_cdeg: 1500,
                elevation_alignment_cdeg: -500,
                triaxial_alignment_digest: [((i as u8).wrapping_add(0x40)); 32],
            })
            .collect()
    }

    fn generate_strata(count: usize) -> Vec<ConductiveMediumPermeabilityEntry> {
        (0..count)
            .map(|i| ConductiveMediumPermeabilityEntry {
                stratum_id: i as u32,
                electrical_conductivity_ms_per_m: 4000,
                relative_permeability_permille: 1250,
                skin_depth_mm: 8500,
                stratum_digest: [((i as u8).wrapping_add(0x70)); 32],
            })
            .collect()
    }

    #[test]
    fn test_stage136_magneto_inductive_mesh_lifecycle() {
        let mut engine = MagnetoInductiveMeshEngine::new(0);
        let tx = make_test_coil_node(0xAA);
        let rx = make_test_coil_node(0xBB);

        let coils = generate_coils(8);
        let strata = generate_strata(4);

        let (desc, wire) = engine
            .execute_full_magneto_inductive_mesh(
                1,
                PROFILE_QUASI_STATIC_NEAR_FIELD,
                &coils,
                &strata,
                15_000,
                1_256,
                1_500, // +15.0 dB
                400,   // 40.0% coupling
                &tx,
                &rx,
            )
            .expect("full lifecycle ok");

        assert_eq!(desc.magic, MAGNETO_INDUCTIVE_MESH_MAGIC);
        assert_eq!(desc.mesh_epoch, 1);
        assert_eq!(desc.flags, FLAG_ALL_MAGNETO_INDUCTIVE_STAGES);
        assert_eq!(desc.active_induction_nodes, 8);
        assert_eq!(desc.carrier_frequency_hz, 15_000);
        assert_eq!(desc.link_margin_cb, 1_500);
        assert_eq!(desc.coupling_permille, 400);

        let decoded = MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire).expect("wire decode");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac().is_ok());
    }

    #[test]
    fn test_stage136_magneto_inductive_mesh_tamper_matrix() {
        let mut engine = MagnetoInductiveMeshEngine::new(5);
        let tx = make_test_coil_node(0x10);
        let rx = make_test_coil_node(0x20);

        let coils = generate_coils(4);
        let strata = generate_strata(2);

        let (desc, mut wire) = engine
            .execute_full_magneto_inductive_mesh(
                6,
                PROFILE_CONDUCTIVE_SEAWATER_PENETRATION,
                &coils,
                &strata,
                150, // 150 Hz ELF
                1_500,
                1_800,
                350,
                &tx,
                &rx,
            )
            .expect("exec ok");

        // 1. Invalid Magic
        wire[0] ^= 0xFF;
        assert!(MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire).is_err());
        wire[0] ^= 0xFF;

        // 2. Tampered epoch -> MAC failure
        wire[8] ^= 0x01;
        assert!(matches!(
            MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire),
            Err(MagnetoInductiveMeshError::MacVerificationFailed)
        ));
        wire[8] ^= 0x01;

        // 3. Sub-threshold coil moment
        let low_moment: u16 = 20; // min is 50
        wire[20..22].copy_from_slice(&low_moment.to_be_bytes());
        assert!(matches!(
            MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire),
            Err(MagnetoInductiveMeshError::InsufficientCoilMoment { .. })
        ));
        wire[20..22].copy_from_slice(&desc.coil_magnetic_moment_am2.to_be_bytes());

        // 4. Sub-threshold permeability
        let low_perm: u16 = 500; // min is 1000
        wire[22..24].copy_from_slice(&low_perm.to_be_bytes());
        assert!(matches!(
            MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire),
            Err(MagnetoInductiveMeshError::InsufficientPermeability { .. })
        ));
        wire[22..24].copy_from_slice(&desc.medium_permeability_mh_per_m.to_be_bytes());

        // 5. Sub-threshold link margin
        let low_margin: i16 = 200; // min is 600
        wire[24..26].copy_from_slice(&low_margin.to_be_bytes());
        assert!(matches!(
            MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire),
            Err(MagnetoInductiveMeshError::InsufficientLinkMargin { .. })
        ));
        wire[24..26].copy_from_slice(&desc.link_margin_cb.to_be_bytes());

        // 6. Sub-threshold coupling
        let low_coupling: u16 = 50; // min is 150
        wire[26..28].copy_from_slice(&low_coupling.to_be_bytes());
        assert!(matches!(
            MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire),
            Err(MagnetoInductiveMeshError::InsufficientCoupling { .. })
        ));
        wire[26..28].copy_from_slice(&desc.coupling_permille.to_be_bytes());

        // 7. Non-zero reserved bytes
        wire[196] = 0xFF;
        assert!(matches!(
            MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire),
            Err(MagnetoInductiveMeshError::NonZeroReservedBytes)
        ));
        wire[196] = 0x00;

        // 8. Keyed MAC tamper
        wire[208] ^= 0x55;
        assert!(matches!(
            MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire),
            Err(MagnetoInductiveMeshError::MacVerificationFailed)
        ));
    }

    #[test]
    fn test_stage136_magneto_inductive_mesh_wire_codec_roundtrip() {
        let mut engine = MagnetoInductiveMeshEngine::new(100);
        let tx = make_test_coil_node(0x33);
        let rx = make_test_coil_node(0x44);

        let coils = generate_coils(16);
        let strata = generate_strata(4);

        let (desc, wire) = engine
            .execute_full_magneto_inductive_mesh(
                101,
                PROFILE_DEEP_SUBTERRANEAN_BOREHOLE,
                &coils,
                &strata,
                5_000,
                3_500,
                2_200,
                550,
                &tx,
                &rx,
            )
            .expect("exec ok");

        assert_eq!(wire.len(), MAGNETO_INDUCTIVE_MESH_WIRE_LEN);
        let decoded = MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire).expect("roundtrip ok");
        assert_eq!(decoded.magic, MAGNETO_INDUCTIVE_MESH_MAGIC);
        assert_eq!(decoded.mesh_profile, PROFILE_DEEP_SUBTERRANEAN_BOREHOLE);
        assert_eq!(decoded.mesh_epoch, 101);
        assert_eq!(decoded.active_induction_nodes, 16);
        assert_eq!(decoded.carrier_frequency_hz, 5_000);
        assert_eq!(decoded.link_margin_cb, 2_200);
        assert_eq!(decoded.coupling_permille, 550);
        assert_eq!(decoded, desc);
    }
}
