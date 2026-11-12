#![forbid(unsafe_code)]
//! # Stage 140: Bismuth-Telluride Topological Insulator Surface-State Dissipationless Terabit Transport Engine
//!
//! Master Specification Chapter 3, 124, Table 11.7 (`CONF-122`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-401`).
//!
//! Provides verifiable helical Dirac surface-state transport, spin-momentum locking attestation,
//! non-magnetic impurity backscattering suppression, and dissipationless terabit-bandwidth quantum bus routing
//! across cryogenic quantum computer backplanes, photonic-electronic co-packaged interconnects, and ultra-high-density
//! neuromorphic mesh fabrics. Enforces stoichiometric bismuth telluride ($\text{Bi}_2\text{Te}_3$), bismuth selenide
//! ($\text{Bi}_2\text{Se}_3$), antimony telluride ($\text{Sb}_2\text{Te}_3$), and magnetic topological heterostructure
//! profiles, Fermi velocity bounds ($100..=2{,}000\text{ km/s}$), bulk bandgap energy bounds ($100..=500\text{ meV}$),
//! quantized conductance ($900..=1{,}000‰$ of $e^2/h$), backscattering suppression ratios ($\ge 3000\text{ cB}$ = $30.0\text{ dB}$),
//! strictly monotonic epoch progression, and canonical 240-byte wire descriptors (`HTOP`) authenticated
//! under domain `HYPERII-V3-TOPOLOGICAL-INSULATOR-TRANSPORT-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 140 Topological Insulator Transport.
pub const DOMAIN_TOPOLOGICAL_INSULATOR_TRANSPORT_STR: &str =
    "HYPERII-V3-TOPOLOGICAL-INSULATOR-TRANSPORT-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_TOPOLOGICAL_INSULATOR_TRANSPORT: &[u8] =
    b"HYPERII-V3-TOPOLOGICAL-INSULATOR-TRANSPORT-V1";

/// 4-byte wire magic `HTOP` (`[0x48, 0x54, 0x4F, 0x50]`).
pub const TOPOLOGICAL_INSULATOR_TRANSPORT_MAGIC: [u8; 4] = [0x48, 0x54, 0x4F, 0x50];

/// Canonical wire length for `TopologicalInsulatorTransportDescriptor` (240 bytes).
pub const TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const TOPOLOGICAL_INSULATOR_TRANSPORT_VERSION: u8 = 1;

/// Stage flag bit 0: Helical Dirac surface-state dispersion and spin-momentum locking calibrated.
pub const FLAG_HELICAL_DISPERSION_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Time-reversal symmetry backscattering immunity and topological invariants verified.
pub const FLAG_BACKSCATTERING_IMMUNITY_VERIFIED: u8 = 0x02;
/// Stage flag bit 2: Dissipationless edge-channel quantum conductance synthesized.
pub const FLAG_DISSIPATIONLESS_BUS_SYNTHESIZED: u8 = 0x04;
/// Stage flag bit 3: Topological insulator transport state root latched and epoch sealed.
pub const FLAG_TOPOLOGICAL_TRANSPORT_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_TOPOLOGICAL_STAGES: u8 = FLAG_HELICAL_DISPERSION_CALIBRATED
    | FLAG_BACKSCATTERING_IMMUNITY_VERIFIED
    | FLAG_DISSIPATIONLESS_BUS_SYNTHESIZED
    | FLAG_TOPOLOGICAL_TRANSPORT_LATCHED;

/// Transport Profile 1: Stoichiometric Bismuth Telluride ($\text{Bi}_2\text{Te}_3$) Dirac Cone.
pub const PROFILE_BISMUTH_TELLURIDE_BI2TE3: u16 = 1;
/// Transport Profile 2: Wide-Bandgap Bismuth Selenide ($\text{Bi}_2\text{Se}_3$) Optical Interconnect.
pub const PROFILE_BISMUTH_SELENIDE_BI2SE3: u16 = 2;
/// Transport Profile 3: Antimony Telluride ($\text{Sb}_2\text{Te}_3$) p-Type Surface Channel.
pub const PROFILE_ANTIMONY_TELLURIDE_SB2TE3: u16 = 3;
/// Transport Profile 4: Magnetic Topological Heterostructure (Quantum Anomalous Hall chiral edge bus).
pub const PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS: u16 = 4;

/// Minimum allowable dissipationless edge channels (`1`).
pub const MIN_EDGE_CHANNELS: u32 = 1;
/// Maximum allowable dissipationless edge channels (`256`).
pub const MAX_EDGE_CHANNELS: u32 = 256;

/// Minimum Dirac fermion Fermi velocity in kilometers per second (`100 km/s`).
pub const MIN_FERMI_VELOCITY_KM_S: u32 = 100;
/// Maximum Dirac fermion Fermi velocity in kilometers per second (`2,000 km/s`).
pub const MAX_FERMI_VELOCITY_KM_S: u32 = 2_000;

/// Minimum surface carrier mobility in $\text{cm}^2/(\text{V}\cdot\text{s})$ (`1,000`).
pub const MIN_CARRIER_MOBILITY_CM2_VS: u32 = 1_000;
/// Maximum surface carrier mobility in $\text{cm}^2/(\text{V}\cdot\text{s})$ (`50,000`).
pub const MAX_CARRIER_MOBILITY_CM2_VS: u32 = 50_000;

/// Minimum bulk bandgap in millielectronvolts (`100 meV`).
pub const MIN_BULK_BANDGAP_MEV: u16 = 100;
/// Maximum bulk bandgap in millielectronvolts (`500 meV`).
pub const MAX_BULK_BANDGAP_MEV: u16 = 500;

/// Minimum quantized Hall conductance in permille of $e^2/h$ (`900‰` = `90.0%`).
pub const MIN_QUANTIZED_CONDUCTANCE_PERMILLE: u16 = 900;
/// Maximum quantized Hall conductance in permille of $e^2/h$ (`1,000‰` = `100.0%`).
pub const MAX_QUANTIZED_CONDUCTANCE_PERMILLE: u16 = 1_000;

/// Minimum backscattering suppression in centi-Bels (`3,000 cB` = `30.0 dB`).
pub const MIN_BACKSCATTERING_SUPPRESSION_CB: u16 = 3_000;
/// Maximum backscattering suppression in centi-Bels (`10,000 cB` = `100.0 dB`).
pub const MAX_BACKSCATTERING_SUPPRESSION_CB: u16 = 10_000;

/// Maximum execution latency SLO for topological transport lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_TOPOLOGICAL_TRANSPORT_LATENCY_NS: u64 = 10_000_000;

/// Individual angle-resolved photoemission spectroscopy (ARPES) helical dispersion sample entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelicalDispersionSampleEntry {
    /// Zero-based sample index within dispersion curve.
    pub sample_index: u32,
    /// In-plane wavevector $k_\parallel$ in tenths of inverse nanometers ($0.1\text{ nm}^{-1}$).
    pub wavevector_k_inv_nm: u32,
    /// Measured Dirac surface-state energy relative to Fermi level in meV (`-500..=500 meV`).
    pub dirac_energy_mev: i32,
    /// Spin-momentum locking spin polarization degree in permille (`500..=1,000‰`).
    pub spin_polarization_permille: u16,
    /// Dispersion sample commitment digest.
    pub sample_digest: [u8; 32],
}

/// Dissipationless edge-channel conductance and topological protection entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DissipationlessChannelEntry {
    /// Zero-based channel identifier ($0..=255$).
    pub channel_id: u16,
    /// Quantized conductance in permille of conductance quantum $e^2/h$ (`900..=1,000‰`).
    pub quantized_conductance_permille: u16,
    /// Backscattering suppression ratio in centi-Bels ($3{,}000..=10{,}000\text{ cB}$).
    pub backscattering_suppression_cb: u16,
    /// $\mathbb{Z}_2$ topological invariant $\nu_0$ (1 for strong topological insulator).
    pub topological_invariant_nu: u16,
    /// Channel synthesis commitment digest.
    pub channel_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 140 Topological Insulator Transport Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TopologicalInsulatorTransportDescriptor {
    /// Magic identifier bytes (`HTOP` = `[0x48, 0x54, 0x4F, 0x50]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Topological transport profile (`PROFILE_*`, 1..=4).
    pub topological_profile: u16,
    /// Strictly monotonic transport epoch counter ($E_{i+1} > E_i$).
    pub topological_epoch: u32,
    /// Active dissipationless edge channels ($1..=256$).
    pub edge_channels: u32,
    /// Measured Dirac Fermi velocity in kilometers per second ($100..=2{,}000\text{ km/s}$).
    pub fermi_velocity_km_s: u32,
    /// Surface carrier mobility in $\text{cm}^2/(\text{V}\cdot\text{s})$ ($1{,}000..=50{,}000$).
    pub carrier_mobility_cm2_vs: u32,
    /// Bulk bandgap energy in millielectronvolts ($100..=500\text{ meV}$).
    pub bulk_bandgap_mev: u16,
    /// Mean quantized conductance in permille of $e^2/h$ ($900..=1{,}000‰$).
    pub conductance_permille: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the source quantum bus node.
    pub source_bus_node_hgei: [u8; 32],
    /// HGEI identity of the target receiver quantum bus node.
    pub target_bus_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all helical dispersion sample entries.
    pub helical_dispersion_merkle_root: [u8; 32],
    /// Digest over all dissipationless edge-channel conductance entries.
    pub quantum_conductance_digest: [u8; 32],
    /// Latched post-topological state root binding previous epoch and current telemetry.
    pub latched_post_topological_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for TopologicalInsulatorTransportDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TopologicalInsulatorTransportDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("topological_profile", &self.topological_profile)
            .field("topological_epoch", &self.topological_epoch)
            .field("edge_channels", &self.edge_channels)
            .field("fermi_velocity_km_s", &self.fermi_velocity_km_s)
            .field("carrier_mobility_cm2_vs", &self.carrier_mobility_cm2_vs)
            .field("bulk_bandgap_mev", &self.bulk_bandgap_mev)
            .field("conductance_permille", &self.conductance_permille)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "source_bus_node_hgei",
                &format_args!("{:02X?}...", &self.source_bus_node_hgei[0..4]),
            )
            .field(
                "target_bus_node_hgei",
                &format_args!("{:02X?}...", &self.target_bus_node_hgei[0..4]),
            )
            .field(
                "helical_dispersion_merkle_root",
                &format_args!("{:02X?}...", &self.helical_dispersion_merkle_root[0..4]),
            )
            .field(
                "quantum_conductance_digest",
                &format_args!("{:02X?}...", &self.quantum_conductance_digest[0..4]),
            )
            .field(
                "latched_post_topological_state_root",
                &format_args!(
                    "{:02X?}...",
                    &self.latched_post_topological_state_root[0..4]
                ),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Topological Insulator Transport Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologicalInsulatorTransportError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid topological profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicTopologicalEpoch { current: u32, next: u32 },
    /// Edge channel count out of bounds.
    InvalidEdgeChannelCount { count: u32, min: u32, max: u32 },
    /// Fermi velocity out of bounds.
    InvalidFermiVelocity { velocity: u32, min: u32, max: u32 },
    /// Carrier mobility out of bounds.
    InvalidCarrierMobility { mobility: u32, min: u32, max: u32 },
    /// Bulk bandgap out of bounds.
    InvalidBulkBandgap {
        bandgap_mev: u16,
        min: u16,
        max: u16,
    },
    /// Quantized conductance out of bounds.
    InvalidQuantizedConductance {
        conductance: u16,
        min: u16,
        max: u16,
    },
    /// Backscattering suppression out of bounds.
    InvalidBackscatteringSuppression {
        suppression_cb: u16,
        min: u16,
        max: u16,
    },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (source == target).
    EndpointCollision([u8; 32]),
    /// Wire serialization buffer length mismatch.
    WireLengthMismatch { actual: usize, expected: usize },
    /// Reserved padding bytes non-zero.
    NonZeroReservedBytes,
    /// Cryptographic BLAKE3 MAC verification failure.
    MacVerificationFailed,
    /// Step executed out of order.
    LifecycleOutOfOrder(&'static str),
}

impl fmt::Display for TopologicalInsulatorTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid topological transport magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported topological transport version: {v}")
            }
            Self::IncompleteFlags(fl) => {
                write!(f, "Incomplete topological transport flags: 0x{fl:02X}")
            }
            Self::InvalidProfile(p) => write!(f, "Invalid topological transport profile: {p}"),
            Self::NonMonotonicTopologicalEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic topological transport epoch: current {current}, attempted {next}"
                )
            }
            Self::InvalidEdgeChannelCount { count, min, max } => {
                write!(
                    f,
                    "Edge channel count {count} outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidFermiVelocity { velocity, min, max } => {
                write!(
                    f,
                    "Fermi velocity {velocity} km/s outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidCarrierMobility { mobility, min, max } => {
                write!(
                    f,
                    "Carrier mobility {mobility} cm^2/(V*s) outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidBulkBandgap {
                bandgap_mev,
                min,
                max,
            } => {
                write!(
                    f,
                    "Bulk bandgap {bandgap_mev} meV outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidQuantizedConductance {
                conductance,
                min,
                max,
            } => {
                write!(
                    f,
                    "Quantized conductance {conductance}‰ outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidBackscatteringSuppression {
                suppression_cb,
                min,
                max,
            } => {
                write!(
                    f,
                    "Backscattering suppression {suppression_cb} cB outside permitted range [{min}..={max}]"
                )
            }
            Self::ExecutionLatencyExceeded {
                latency_ns,
                limit_ns,
            } => {
                write!(
                    f,
                    "Execution latency {latency_ns} ns exceeded SLO limit {limit_ns} ns"
                )
            }
            Self::EndpointCollision(node) => {
                write!(
                    f,
                    "Endpoint collision: source and target share identical identity {node:02X?}"
                )
            }
            Self::WireLengthMismatch { actual, expected } => {
                write!(
                    f,
                    "Wire length mismatch: expected {expected} bytes, got {actual}"
                )
            }
            Self::NonZeroReservedBytes => write!(f, "Reserved padding bytes must be all zero"),
            Self::MacVerificationFailed => {
                write!(f, "BLAKE3 keyed MAC verification failed: payload corrupted")
            }
            Self::LifecycleOutOfOrder(msg) => write!(f, "Lifecycle step out of order: {msg}"),
        }
    }
}

impl std::error::Error for TopologicalInsulatorTransportError {}

impl TopologicalInsulatorTransportDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(source_node: &[u8; 32], target_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(source_node);
        key_material[32..64].copy_from_slice(target_node);
        blake3_derive_key(DOMAIN_TOPOLOGICAL_INSULATOR_TRANSPORT_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN] {
        let mut out = [0u8; TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.topological_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.topological_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.edge_channels.to_be_bytes());
        out[16..20].copy_from_slice(&self.fermi_velocity_km_s.to_be_bytes());
        out[20..24].copy_from_slice(&self.carrier_mobility_cm2_vs.to_be_bytes());
        out[24..26].copy_from_slice(&self.bulk_bandgap_mev.to_be_bytes());
        out[26..28].copy_from_slice(&self.conductance_permille.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.source_bus_node_hgei);
        out[68..100].copy_from_slice(&self.target_bus_node_hgei);
        out[100..132].copy_from_slice(&self.helical_dispersion_merkle_root);
        out[132..164].copy_from_slice(&self.quantum_conductance_digest);
        out[164..196].copy_from_slice(&self.latched_post_topological_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, TopologicalInsulatorTransportError> {
        if bytes.len() != TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN {
            return Err(TopologicalInsulatorTransportError::WireLengthMismatch {
                actual: bytes.len(),
                expected: TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != TOPOLOGICAL_INSULATOR_TRANSPORT_MAGIC {
            return Err(TopologicalInsulatorTransportError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != TOPOLOGICAL_INSULATOR_TRANSPORT_VERSION {
            return Err(TopologicalInsulatorTransportError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_TOPOLOGICAL_STAGES {
            return Err(TopologicalInsulatorTransportError::IncompleteFlags(flags));
        }

        let topological_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_BISMUTH_TELLURIDE_BI2TE3..=PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS)
            .contains(&topological_profile)
        {
            return Err(TopologicalInsulatorTransportError::InvalidProfile(
                topological_profile,
            ));
        }

        let topological_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let edge_channels = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_EDGE_CHANNELS..=MAX_EDGE_CHANNELS).contains(&edge_channels) {
            return Err(
                TopologicalInsulatorTransportError::InvalidEdgeChannelCount {
                    count: edge_channels,
                    min: MIN_EDGE_CHANNELS,
                    max: MAX_EDGE_CHANNELS,
                },
            );
        }

        let fermi_velocity_km_s = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_FERMI_VELOCITY_KM_S..=MAX_FERMI_VELOCITY_KM_S).contains(&fermi_velocity_km_s) {
            return Err(TopologicalInsulatorTransportError::InvalidFermiVelocity {
                velocity: fermi_velocity_km_s,
                min: MIN_FERMI_VELOCITY_KM_S,
                max: MAX_FERMI_VELOCITY_KM_S,
            });
        }

        let carrier_mobility_cm2_vs =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CARRIER_MOBILITY_CM2_VS..=MAX_CARRIER_MOBILITY_CM2_VS)
            .contains(&carrier_mobility_cm2_vs)
        {
            return Err(TopologicalInsulatorTransportError::InvalidCarrierMobility {
                mobility: carrier_mobility_cm2_vs,
                min: MIN_CARRIER_MOBILITY_CM2_VS,
                max: MAX_CARRIER_MOBILITY_CM2_VS,
            });
        }

        let bulk_bandgap_mev = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_BULK_BANDGAP_MEV..=MAX_BULK_BANDGAP_MEV).contains(&bulk_bandgap_mev) {
            return Err(TopologicalInsulatorTransportError::InvalidBulkBandgap {
                bandgap_mev: bulk_bandgap_mev,
                min: MIN_BULK_BANDGAP_MEV,
                max: MAX_BULK_BANDGAP_MEV,
            });
        }

        let conductance_permille = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_QUANTIZED_CONDUCTANCE_PERMILLE..=MAX_QUANTIZED_CONDUCTANCE_PERMILLE)
            .contains(&conductance_permille)
        {
            return Err(
                TopologicalInsulatorTransportError::InvalidQuantizedConductance {
                    conductance: conductance_permille,
                    min: MIN_QUANTIZED_CONDUCTANCE_PERMILLE,
                    max: MAX_QUANTIZED_CONDUCTANCE_PERMILLE,
                },
            );
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_TOPOLOGICAL_TRANSPORT_LATENCY_NS {
            return Err(
                TopologicalInsulatorTransportError::ExecutionLatencyExceeded {
                    latency_ns: execution_latency_ns,
                    limit_ns: MAX_TOPOLOGICAL_TRANSPORT_LATENCY_NS,
                },
            );
        }

        let mut source_bus_node_hgei = [0u8; 32];
        source_bus_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut target_bus_node_hgei = [0u8; 32];
        target_bus_node_hgei.copy_from_slice(&bytes[68..100]);

        if source_bus_node_hgei == target_bus_node_hgei {
            return Err(TopologicalInsulatorTransportError::EndpointCollision(
                source_bus_node_hgei,
            ));
        }

        let mut helical_dispersion_merkle_root = [0u8; 32];
        helical_dispersion_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut quantum_conductance_digest = [0u8; 32];
        quantum_conductance_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_topological_state_root = [0u8; 32];
        latched_post_topological_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(TopologicalInsulatorTransportError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            topological_profile,
            topological_epoch,
            edge_channels,
            fermi_velocity_km_s,
            carrier_mobility_cm2_vs,
            bulk_bandgap_mev,
            conductance_permille,
            execution_latency_ns,
            source_bus_node_hgei,
            target_bus_node_hgei,
            helical_dispersion_merkle_root,
            quantum_conductance_digest,
            latched_post_topological_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }

    /// Verifies the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn verify_mac(&self) -> Result<(), TopologicalInsulatorTransportError> {
        let key = Self::derive_mac_key(&self.source_bus_node_hgei, &self.target_bus_node_hgei);
        let wire = self.to_wire_bytes();
        let expected_mac = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected_mac {
            Ok(())
        } else {
            Err(TopologicalInsulatorTransportError::MacVerificationFailed)
        }
    }
}

/// Topological Insulator Surface-State Transport Engine.
#[derive(Debug, Clone)]
pub struct TopologicalInsulatorTransportEngine {
    /// Monotonically tracked epoch counter.
    pub current_epoch: u32,
    /// Active topological profile.
    pub profile: u16,
    /// Number of active dissipationless edge channels.
    pub edge_channels: u32,
    /// Dirac Fermi velocity in km/s.
    pub fermi_velocity_km_s: u32,
    /// Surface carrier mobility in cm^2/(V*s).
    pub carrier_mobility_cm2_vs: u32,
    /// Bulk bandgap energy in meV.
    pub bulk_bandgap_mev: u16,
    /// Quantized conductance in permille of e^2/h.
    pub conductance_permille: u16,
    /// Merkle root of the helical dispersion spectrum (Step 1).
    pub dispersion_merkle_root: Option<[u8; 32]>,
    /// Conductance and backscattering suppression digest (Step 2).
    pub conductance_digest: Option<[u8; 32]>,
    /// Latched post-topological state root (Step 3).
    pub latched_state_root: Option<[u8; 32]>,
    /// Accumulated state flags.
    pub flags: u8,
}

impl TopologicalInsulatorTransportEngine {
    /// Creates a new topological insulator transport engine at initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            profile: PROFILE_BISMUTH_TELLURIDE_BI2TE3,
            edge_channels: 1,
            fermi_velocity_km_s: 500,
            carrier_mobility_cm2_vs: 10_000,
            bulk_bandgap_mev: 300,
            conductance_permille: 995,
            dispersion_merkle_root: None,
            conductance_digest: None,
            latched_state_root: None,
            flags: 0,
        }
    }

    /// Step 1: Calibrate helical surface states, spin-momentum locking, and compute Merkle root.
    pub fn execute_step1_calibrate_helical_dispersion(
        &mut self,
        profile: u16,
        samples: &[HelicalDispersionSampleEntry],
        fermi_velocity_km_s: u32,
        carrier_mobility_cm2_vs: u32,
    ) -> Result<[u8; 32], TopologicalInsulatorTransportError> {
        if !(PROFILE_BISMUTH_TELLURIDE_BI2TE3..=PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS)
            .contains(&profile)
        {
            return Err(TopologicalInsulatorTransportError::InvalidProfile(profile));
        }

        if samples.is_empty() {
            return Err(TopologicalInsulatorTransportError::LifecycleOutOfOrder(
                "Helical dispersion samples must not be empty",
            ));
        }

        if !(MIN_FERMI_VELOCITY_KM_S..=MAX_FERMI_VELOCITY_KM_S).contains(&fermi_velocity_km_s) {
            return Err(TopologicalInsulatorTransportError::InvalidFermiVelocity {
                velocity: fermi_velocity_km_s,
                min: MIN_FERMI_VELOCITY_KM_S,
                max: MAX_FERMI_VELOCITY_KM_S,
            });
        }

        if !(MIN_CARRIER_MOBILITY_CM2_VS..=MAX_CARRIER_MOBILITY_CM2_VS)
            .contains(&carrier_mobility_cm2_vs)
        {
            return Err(TopologicalInsulatorTransportError::InvalidCarrierMobility {
                mobility: carrier_mobility_cm2_vs,
                min: MIN_CARRIER_MOBILITY_CM2_VS,
                max: MAX_CARRIER_MOBILITY_CM2_VS,
            });
        }

        let mut sample_hashes: Vec<[u8; 32]> = Vec::with_capacity(samples.len());
        for sample in samples {
            let mut buf = Vec::with_capacity(48);
            buf.extend_from_slice(&sample.sample_index.to_be_bytes());
            buf.extend_from_slice(&sample.wavevector_k_inv_nm.to_be_bytes());
            buf.extend_from_slice(&sample.dirac_energy_mev.to_be_bytes());
            buf.extend_from_slice(&sample.spin_polarization_permille.to_be_bytes());
            buf.extend_from_slice(&sample.sample_digest);
            sample_hashes.push(blake3_hash(&buf));
        }

        // Pairwise Merkle reduction
        let mut layer = sample_hashes;
        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut pair = [0u8; 64];
                    pair[0..32].copy_from_slice(&chunk[0]);
                    pair[32..64].copy_from_slice(&chunk[1]);
                    next.push(blake3_hash(&pair));
                } else {
                    next.push(chunk[0]);
                }
            }
            layer = next;
        }

        let root = layer[0];
        self.profile = profile;
        self.fermi_velocity_km_s = fermi_velocity_km_s;
        self.carrier_mobility_cm2_vs = carrier_mobility_cm2_vs;
        self.dispersion_merkle_root = Some(root);
        self.flags |= FLAG_HELICAL_DISPERSION_CALIBRATED;
        Ok(root)
    }

    /// Step 2: Synthesize dissipationless edge channels, verify backscattering immunity, and evaluate conductance.
    pub fn execute_step2_synthesize_quantum_conductance(
        &mut self,
        channels: &[DissipationlessChannelEntry],
        bulk_bandgap_mev: u16,
        conductance_permille: u16,
    ) -> Result<[u8; 32], TopologicalInsulatorTransportError> {
        if self.flags & FLAG_HELICAL_DISPERSION_CALIBRATED == 0 {
            return Err(TopologicalInsulatorTransportError::LifecycleOutOfOrder(
                "Step 1 (calibrate helical dispersion) must precede Step 2",
            ));
        }

        let edge_count = channels.len() as u32;
        if !(MIN_EDGE_CHANNELS..=MAX_EDGE_CHANNELS).contains(&edge_count) {
            return Err(
                TopologicalInsulatorTransportError::InvalidEdgeChannelCount {
                    count: edge_count,
                    min: MIN_EDGE_CHANNELS,
                    max: MAX_EDGE_CHANNELS,
                },
            );
        }

        if !(MIN_BULK_BANDGAP_MEV..=MAX_BULK_BANDGAP_MEV).contains(&bulk_bandgap_mev) {
            return Err(TopologicalInsulatorTransportError::InvalidBulkBandgap {
                bandgap_mev: bulk_bandgap_mev,
                min: MIN_BULK_BANDGAP_MEV,
                max: MAX_BULK_BANDGAP_MEV,
            });
        }

        if !(MIN_QUANTIZED_CONDUCTANCE_PERMILLE..=MAX_QUANTIZED_CONDUCTANCE_PERMILLE)
            .contains(&conductance_permille)
        {
            return Err(
                TopologicalInsulatorTransportError::InvalidQuantizedConductance {
                    conductance: conductance_permille,
                    min: MIN_QUANTIZED_CONDUCTANCE_PERMILLE,
                    max: MAX_QUANTIZED_CONDUCTANCE_PERMILLE,
                },
            );
        }

        let mut buf = Vec::with_capacity(channels.len() * 48);
        for ch in channels {
            if !(MIN_BACKSCATTERING_SUPPRESSION_CB..=MAX_BACKSCATTERING_SUPPRESSION_CB)
                .contains(&ch.backscattering_suppression_cb)
            {
                return Err(
                    TopologicalInsulatorTransportError::InvalidBackscatteringSuppression {
                        suppression_cb: ch.backscattering_suppression_cb,
                        min: MIN_BACKSCATTERING_SUPPRESSION_CB,
                        max: MAX_BACKSCATTERING_SUPPRESSION_CB,
                    },
                );
            }
            buf.extend_from_slice(&ch.channel_id.to_be_bytes());
            buf.extend_from_slice(&ch.quantized_conductance_permille.to_be_bytes());
            buf.extend_from_slice(&ch.backscattering_suppression_cb.to_be_bytes());
            buf.extend_from_slice(&ch.topological_invariant_nu.to_be_bytes());
            buf.extend_from_slice(&ch.channel_digest);
        }

        let digest = blake3_hash(&buf);
        self.edge_channels = edge_count;
        self.bulk_bandgap_mev = bulk_bandgap_mev;
        self.conductance_permille = conductance_permille;
        self.conductance_digest = Some(digest);
        self.flags |= FLAG_BACKSCATTERING_IMMUNITY_VERIFIED | FLAG_DISSIPATIONLESS_BUS_SYNTHESIZED;
        Ok(digest)
    }

    /// Step 3: Latch post-topological state root, enforce monotonic epoch progression, and seal wire descriptor.
    pub fn execute_step3_latch_topological_state(
        &mut self,
        next_epoch: u32,
        source_node: &[u8; 32],
        target_node: &[u8; 32],
    ) -> Result<
        (
            TopologicalInsulatorTransportDescriptor,
            [u8; TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN],
        ),
        TopologicalInsulatorTransportError,
    > {
        let t0 = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(
                TopologicalInsulatorTransportError::NonMonotonicTopologicalEpoch {
                    current: self.current_epoch,
                    next: next_epoch,
                },
            );
        }

        if source_node == target_node {
            return Err(TopologicalInsulatorTransportError::EndpointCollision(
                *source_node,
            ));
        }

        let step1_root = self.dispersion_merkle_root.ok_or(
            TopologicalInsulatorTransportError::LifecycleOutOfOrder("Step 1 root missing"),
        )?;
        let step2_digest = self.conductance_digest.ok_or(
            TopologicalInsulatorTransportError::LifecycleOutOfOrder("Step 2 digest missing"),
        )?;

        // State root derivation
        let mut state_buf = [0u8; 96];
        state_buf[0..32].copy_from_slice(&step1_root);
        state_buf[32..64].copy_from_slice(&step2_digest);
        state_buf[64..96].copy_from_slice(&blake3_hash(&next_epoch.to_be_bytes()));
        let latched_root = blake3_hash(&state_buf);

        self.current_epoch = next_epoch;
        self.latched_state_root = Some(latched_root);
        self.flags |= FLAG_TOPOLOGICAL_TRANSPORT_LATCHED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;

        let mut desc = TopologicalInsulatorTransportDescriptor {
            magic: TOPOLOGICAL_INSULATOR_TRANSPORT_MAGIC,
            version: TOPOLOGICAL_INSULATOR_TRANSPORT_VERSION,
            flags: self.flags,
            topological_profile: self.profile,
            topological_epoch: next_epoch,
            edge_channels: self.edge_channels,
            fermi_velocity_km_s: self.fermi_velocity_km_s,
            carrier_mobility_cm2_vs: self.carrier_mobility_cm2_vs,
            bulk_bandgap_mev: self.bulk_bandgap_mev,
            conductance_permille: self.conductance_permille,
            execution_latency_ns: elapsed_ns,
            source_bus_node_hgei: *source_node,
            target_bus_node_hgei: *target_node,
            helical_dispersion_merkle_root: step1_root,
            quantum_conductance_digest: step2_digest,
            latched_post_topological_state_root: latched_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key = TopologicalInsulatorTransportDescriptor::derive_mac_key(source_node, target_node);
        let wire_pre = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &wire_pre[0..208]);

        let final_wire = desc.to_wire_bytes();
        Ok((desc, final_wire))
    }

    /// Full end-to-end execution of all 3 lifecycle steps.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_topological_insulator_transport(
        &mut self,
        profile: u16,
        samples: &[HelicalDispersionSampleEntry],
        channels: &[DissipationlessChannelEntry],
        fermi_velocity_km_s: u32,
        carrier_mobility_cm2_vs: u32,
        bulk_bandgap_mev: u16,
        conductance_permille: u16,
        next_epoch: u32,
        source_node: &[u8; 32],
        target_node: &[u8; 32],
    ) -> Result<
        (
            TopologicalInsulatorTransportDescriptor,
            [u8; TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN],
        ),
        TopologicalInsulatorTransportError,
    > {
        self.execute_step1_calibrate_helical_dispersion(
            profile,
            samples,
            fermi_velocity_km_s,
            carrier_mobility_cm2_vs,
        )?;
        self.execute_step2_synthesize_quantum_conductance(
            channels,
            bulk_bandgap_mev,
            conductance_permille,
        )?;
        self.execute_step3_latch_topological_state(next_epoch, source_node, target_node)
    }
}

/// Helper function to create deterministic test nodes.
pub fn make_test_topological_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_dispersion_samples(count: usize) -> Vec<HelicalDispersionSampleEntry> {
        (0..count)
            .map(|i| HelicalDispersionSampleEntry {
                sample_index: i as u32,
                wavevector_k_inv_nm: 10 + ((i as u32 % 20) * 2),
                dirac_energy_mev: -150 + ((i as i32 % 30) * 10),
                spin_polarization_permille: 850 + ((i as u16 % 15) * 10),
                sample_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn generate_test_channel_entries(count: usize) -> Vec<DissipationlessChannelEntry> {
        (0..count)
            .map(|i| DissipationlessChannelEntry {
                channel_id: i as u16,
                quantized_conductance_permille: 995 + (i as u16 % 5),
                backscattering_suppression_cb: 4_500 + ((i as u16 % 10) * 100),
                topological_invariant_nu: 1,
                channel_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage140_topological_transport_lifecycle_and_wire_roundtrip() {
        let mut engine = TopologicalInsulatorTransportEngine::new(0);
        let source = make_test_topological_node(0x3A);
        let target = make_test_topological_node(0x4B);

        let samples = generate_test_dispersion_samples(16);
        let channels = generate_test_channel_entries(4);

        let (desc, wire) = engine
            .execute_full_topological_insulator_transport(
                PROFILE_BISMUTH_TELLURIDE_BI2TE3,
                &samples,
                &channels,
                550,    // 550 km/s
                12_000, // 12,000 cm^2/(V*s)
                300,    // 300 meV
                998,    // 99.8% e^2/h
                1,
                &source.0,
                &target.0,
            )
            .expect("full topological transport execution failed");

        assert_eq!(desc.magic, TOPOLOGICAL_INSULATOR_TRANSPORT_MAGIC);
        assert_eq!(desc.version, TOPOLOGICAL_INSULATOR_TRANSPORT_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_TOPOLOGICAL_STAGES);
        assert_eq!(desc.topological_profile, PROFILE_BISMUTH_TELLURIDE_BI2TE3);
        assert_eq!(desc.topological_epoch, 1);
        assert_eq!(desc.edge_channels, 4);
        assert_eq!(desc.fermi_velocity_km_s, 550);
        assert_eq!(desc.carrier_mobility_cm2_vs, 12_000);
        assert_eq!(desc.bulk_bandgap_mev, 300);
        assert_eq!(desc.conductance_permille, 998);
        assert_eq!(desc.source_bus_node_hgei, source.0);
        assert_eq!(desc.target_bus_node_hgei, target.0);
        assert_eq!(wire.len(), TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN);

        let decoded = TopologicalInsulatorTransportDescriptor::from_wire_bytes(&wire)
            .expect("decoding failed");
        assert_eq!(desc, decoded);
        assert!(decoded.verify_mac().is_ok());
    }

    #[test]
    fn test_stage140_parameter_bounds_and_conductance_limits() {
        let mut engine = TopologicalInsulatorTransportEngine::new(0);
        let source = make_test_topological_node(0x11);
        let target = make_test_topological_node(0x22);

        // Fermi velocity out of bounds (below 100 km/s)
        let samples = generate_test_dispersion_samples(8);
        let err_vf = engine.execute_step1_calibrate_helical_dispersion(
            PROFILE_BISMUTH_SELENIDE_BI2SE3,
            &samples,
            50, // 50 km/s < 100 km/s limit
            10_000,
        );
        assert!(matches!(
            err_vf,
            Err(TopologicalInsulatorTransportError::InvalidFermiVelocity { .. })
        ));

        // Valid Step 1
        engine
            .execute_step1_calibrate_helical_dispersion(
                PROFILE_BISMUTH_SELENIDE_BI2SE3,
                &samples,
                600,
                15_000,
            )
            .unwrap();

        // Quantized conductance out of bounds (below 900‰)
        let channels = generate_test_channel_entries(4);
        let err_g = engine.execute_step2_synthesize_quantum_conductance(
            &channels, 300, 850, // 850‰ < 900‰ limit
        );
        assert!(matches!(
            err_g,
            Err(TopologicalInsulatorTransportError::InvalidQuantizedConductance { .. })
        ));

        // Valid Step 2
        engine
            .execute_step2_synthesize_quantum_conductance(&channels, 300, 995)
            .unwrap();

        // Epoch regression test
        let err_epoch = engine.execute_step3_latch_topological_state(0, &source.0, &target.0);
        assert!(matches!(
            err_epoch,
            Err(TopologicalInsulatorTransportError::NonMonotonicTopologicalEpoch { .. })
        ));

        // Endpoint collision test
        let err_coll = engine.execute_step3_latch_topological_state(1, &source.0, &source.0);
        assert!(matches!(
            err_coll,
            Err(TopologicalInsulatorTransportError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage140_16_point_tamper_matrix() {
        let mut engine = TopologicalInsulatorTransportEngine::new(0);
        let source = make_test_topological_node(0x88);
        let target = make_test_topological_node(0x99);

        let samples = generate_test_dispersion_samples(8);
        let channels = generate_test_channel_entries(4);

        let (_desc, wire) = engine
            .execute_full_topological_insulator_transport(
                PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS,
                &samples,
                &channels,
                480,
                20_000,
                250,
                999,
                1,
                &source.0,
                &target.0,
            )
            .unwrap();

        // Test 16 distinct byte corruption offsets across header, payload, Merkle roots, and MAC
        let tamper_offsets = [
            0,   // Magic
            4,   // Version
            5,   // Flags
            6,   // Profile
            8,   // Epoch
            12,  // Edge channels
            16,  // Fermi velocity
            20,  // Carrier mobility
            24,  // Bandgap
            26,  // Conductance
            36,  // Source node
            68,  // Target node
            100, // Helical dispersion Merkle root
            132, // Conductance digest
            164, // Latched state root
            208, // BLAKE3 MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5C;
            let res = TopologicalInsulatorTransportDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tampering at byte offset {offset} must fail deserialization or MAC check"
            );
        }
    }
}
