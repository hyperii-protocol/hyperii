#![forbid(unsafe_code)]

//! # Topological Photonic Crystal Waveguide Resonator & Valley-Hall Quantum State Router Engine
//!
//! **Stage 165 Implementation** — Conformance Specification Gate: **`CONF-147`**
//!
//! Master Specification Chapter 4, 143, Table 12.25 (`CONF-147`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements topological valley-Hall photonic crystal waveguide resonators and quantum state routers.
//! Exploits broken spatial inversion symmetry ($C_{3v}$) in honeycomb/hexagonal dielectric lattices to
//! generate opposing valley Chern numbers ($C_v = \pm 1/2$) at the $K$ and $K'$ valleys of the Brillouin
//! zone. Synthesizes topologically protected chiral photonic edge states at domain boundaries that exhibit
//! immunity to backscattering at sharp $60^\circ$ and $120^\circ$ waveguide corners, routing quantum states
//! with ultra-high fidelity across wide spectral bands from microwave/sub-THz up to telecom optical wavelengths.
//!
//! Enforces evaluated lattice elements ($16..=4{,}096$), bandgap center frequencies ($100..=500{,}000\text{ GHz}$),
//! valley splitting frequencies ($10..=5{,}000\text{ MHz}$), backscattering suppression ratios ($10..=100\text{ dB}$),
//! propagation losses ($1..=5{,}000\text{ m-dB/mm}$ = $0.001..=5.0\text{ dB/mm}$), operating temperatures
//! ($10..=400{,}000\text{ mK}$), routing fidelities ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$), strictly monotonic epoch
//! progression ($E_{k+1} > E_k$), endpoint collision prevention, and canonical 240-byte wire descriptors (`HTPC`)
//! authenticated under domain `HYPERII-V3-TOPOLOGICAL-PHOTONIC-CRYSTAL-V1`.

use std::fmt;
use std::time::Instant;

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};

// ============================================================================
// CONSTANTS & WIRE SPECIFICATIONS (Stage 165 - CONF-147)
// ============================================================================

/// Wire magic header bytes for Stage 165: `HTPC` (`0x48, 0x54, 0x50, 0x43`).
pub const TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC: [u8; 4] = [0x48, 0x54, 0x50, 0x43];

/// Wire protocol version for Topological Photonic Crystal Router.
pub const TOPOLOGICAL_PHOTONIC_CRYSTAL_VERSION: u8 = 1;

/// Canonical wire representation length in bytes (strictly 240 bytes, zero padding).
pub const TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN: usize = 240;

/// Cryptographic domain separation string for Stage 165 BLAKE3 operations.
pub const DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL_STR: &str =
    "HYPERII-V3-TOPOLOGICAL-PHOTONIC-CRYSTAL-V1";

/// Cryptographic domain separation byte slice for Stage 165 BLAKE3 operations.
pub const DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL: &[u8] =
    DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL_STR.as_bytes();

// ----------------------------------------------------------------------------
// Profiles for Stage 165 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Silicon honeycomb valley-Hall photonic crystal topological circuit.
pub const PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT: u16 = 1;

/// Profile 2: Gallium arsenide chiral quantum dot topological router.
pub const PROFILE_GALLIUM_ARSENIDE_CHIRAL_QUANTUM_ROUTER: u16 = 2;

/// Profile 3: Thin-film lithium niobate electro-optic topological mesh.
pub const PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_TOPOLOGICAL_MESH: u16 = 3;

/// Profile 4: Superconducting microwave topological circuit resonator.
pub const PROFILE_SUPERCONDUCTING_MICROWAVE_TOPOLOGICAL_CIRCUIT: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Lattice elements, bandgap center, valley splitting, and backscattering suppression calibrated.
pub const FLAG_TOPOLOGICAL_LATTICE_CALIBRATED: u8 = 0x01;

/// Step 2: Propagation loss, operating temperatures, and routing fidelity measured.
pub const FLAG_VALLEY_HALL_ROUTING_MEASURED: u8 = 0x02;

/// Step 3: Topological router post-state root latched with monotonic epoch progression.
pub const FLAG_TOPOLOGICAL_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_TOPOLOGICAL_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_TOPOLOGICAL_STAGES: u8 = FLAG_TOPOLOGICAL_LATTICE_CALIBRATED
    | FLAG_VALLEY_HALL_ROUTING_MEASURED
    | FLAG_TOPOLOGICAL_STATE_LATCHED
    | FLAG_TOPOLOGICAL_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated topological lattice elements (16).
pub const MIN_TOPOLOGICAL_LATTICE_ELEMENTS: u32 = 16;
/// Maximum evaluated topological lattice elements (4096).
pub const MAX_TOPOLOGICAL_LATTICE_ELEMENTS: u32 = 4096;

/// Minimum topological bandgap center frequency in GHz (100 GHz).
pub const MIN_BANDGAP_CENTER_GHZ: u32 = 100;
/// Maximum topological bandgap center frequency in GHz (500,000 GHz = 500 THz).
pub const MAX_BANDGAP_CENTER_GHZ: u32 = 500_000;

/// Minimum valley splitting frequency in MHz (10 MHz).
pub const MIN_VALLEY_SPLITTING_MHZ: u32 = 10;
/// Maximum valley splitting frequency in MHz (5,000 MHz = 5 GHz).
pub const MAX_VALLEY_SPLITTING_MHZ: u32 = 5_000;

/// Minimum backscattering suppression in dB (10 dB).
pub const MIN_BACKSCATTERING_SUPPRESSION_DB: u32 = 10;
/// Maximum backscattering suppression in dB (100 dB).
pub const MAX_BACKSCATTERING_SUPPRESSION_DB: u32 = 100;

/// Minimum propagation loss in milli-dB per mm (1 m-dB/mm = 0.001 dB/mm).
pub const MIN_PROPAGATION_LOSS_MD_B_PER_MM: u32 = 1;
/// Maximum propagation loss in milli-dB per mm (5,000 m-dB/mm = 5.0 dB/mm).
pub const MAX_PROPAGATION_LOSS_MD_B_PER_MM: u32 = 5_000;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_TOPOLOGICAL_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (400,000 mK = 400 K).
pub const MAX_TOPOLOGICAL_TEMP_MK: u32 = 400_000;

/// Minimum valley routing state fidelity in permille (800 = 80.0%).
pub const MIN_ROUTING_FIDELITY_PERMILLE: u32 = 800;
/// Maximum valley routing state fidelity in permille (999 = 99.9%).
pub const MAX_ROUTING_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_TOPOLOGICAL_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual topological lattice unit cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopologicalLatticeCalibrationEntry {
    /// Unit cell index (0..=4095).
    pub element_index: u32,
    /// Topological bandgap center frequency in GHz.
    pub bandgap_center_ghz: u32,
    /// Valley splitting frequency $\Delta \omega_v$ in MHz.
    pub valley_splitting_mhz: u32,
    /// Backscattering suppression ratio at sharp bends in dB.
    pub backscattering_suppression_db: u32,
}

/// Telemetry measurement record for valley-Hall routing dynamics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValleyHallRoutingTelemetryEntry {
    /// Unit cell index.
    pub element_index: u32,
    /// Propagation loss in milli-dB per mm.
    pub propagation_loss_md_b_per_mm: u32,
    /// Ambient operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Valley routing quantum state fidelity in permille.
    pub routing_fidelity_permille: u32,
}

/// Output of step 2 valley-Hall routing measurement: (telemetry_digest, mean_loss, mean_temp, mean_fidelity).
pub type ValleyHallOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 165 Topological Photonic Crystal Router Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopologicalPhotonicCrystalDescriptor {
    /// Magic header bytes (`HTPC` = `[0x48, 0x54, 0x50, 0x43]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected topological profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated topological lattice elements count (16..=4096).
    pub lattice_elements: u32,
    /// Mean topological bandgap center frequency in GHz.
    pub bandgap_center_ghz: u32,
    /// Mean valley splitting frequency in MHz.
    pub valley_splitting_mhz: u32,
    /// Mean backscattering suppression in dB.
    pub backscattering_suppression_db: u32,
    /// Mean propagation loss in milli-dB per mm.
    pub propagation_loss_md_b_per_mm: u32,
    /// Mean operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean valley routing state fidelity in permille.
    pub routing_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all lattice calibration records (32 bytes).
    pub lattice_merkle_root: [u8; 32],
    /// Telemetry digest over valley-Hall routing measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after topological transition (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<TopologicalPhotonicCrystalDescriptor>()
        == TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN,
    "TopologicalPhotonicCrystalDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 165 Topological Photonic Crystal Router operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologicalPhotonicCrystalError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HTPC`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Lattice elements count was outside permissible bounds.
    InvalidLatticeElements { count: u32, min: u32, max: u32 },
    /// Bandgap center frequency was outside permissible bounds.
    InvalidBandgapCenter { freq_ghz: u32, min: u32, max: u32 },
    /// Valley splitting frequency was outside permissible bounds.
    InvalidValleySplitting { split_mhz: u32, min: u32, max: u32 },
    /// Backscattering suppression was outside permissible bounds.
    InvalidBackscatteringSuppression {
        suppression_db: u32,
        min: u32,
        max: u32,
    },
    /// Propagation loss was outside permissible bounds.
    InvalidPropagationLoss { loss_md_b: u32, min: u32, max: u32 },
    /// Operating temperature was outside permissible bounds.
    InvalidTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Routing fidelity was outside permissible bounds.
    InvalidRoutingFidelity {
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

impl fmt::Display for TopologicalPhotonicCrystalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HTPC)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown topological profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidLatticeElements { count, min, max } => {
                write!(
                    f,
                    "Invalid lattice elements count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidBandgapCenter { freq_ghz, min, max } => {
                write!(
                    f,
                    "Invalid bandgap center: {} GHz (valid: {}..={})",
                    freq_ghz, min, max
                )
            }
            Self::InvalidValleySplitting {
                split_mhz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid valley splitting: {} MHz (valid: {}..={})",
                    split_mhz, min, max
                )
            }
            Self::InvalidBackscatteringSuppression {
                suppression_db,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid backscattering suppression: {} dB (valid: {}..={})",
                    suppression_db, min, max
                )
            }
            Self::InvalidPropagationLoss {
                loss_md_b,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid propagation loss: {} m-dB/mm (valid: {}..={})",
                    loss_md_b, min, max
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidRoutingFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid routing fidelity: {} permille (valid: {}..={})",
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

impl std::error::Error for TopologicalPhotonicCrystalError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl TopologicalPhotonicCrystalDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN] {
        let mut buf = [0u8; TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.lattice_elements.to_le_bytes());
        buf[16..20].copy_from_slice(&self.bandgap_center_ghz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.valley_splitting_mhz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.backscattering_suppression_db.to_le_bytes());
        buf[28..32].copy_from_slice(&self.propagation_loss_md_b_per_mm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.routing_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.lattice_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, TopologicalPhotonicCrystalError> {
        if bytes.len() != TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN {
            return Err(TopologicalPhotonicCrystalError::InvalidWireLength(
                bytes.len(),
            ));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC {
            return Err(TopologicalPhotonicCrystalError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != TOPOLOGICAL_PHOTONIC_CRYSTAL_VERSION {
            return Err(TopologicalPhotonicCrystalError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_TOPOLOGICAL_STAGES {
            return Err(TopologicalPhotonicCrystalError::IncompleteLifecycleFlags(
                flags,
            ));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT
            ..=PROFILE_SUPERCONDUCTING_MICROWAVE_TOPOLOGICAL_CIRCUIT)
            .contains(&profile_id)
        {
            return Err(TopologicalPhotonicCrystalError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let lattice_elements = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_TOPOLOGICAL_LATTICE_ELEMENTS..=MAX_TOPOLOGICAL_LATTICE_ELEMENTS)
            .contains(&lattice_elements)
        {
            return Err(TopologicalPhotonicCrystalError::InvalidLatticeElements {
                count: lattice_elements,
                min: MIN_TOPOLOGICAL_LATTICE_ELEMENTS,
                max: MAX_TOPOLOGICAL_LATTICE_ELEMENTS,
            });
        }

        let bandgap_center_ghz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_BANDGAP_CENTER_GHZ..=MAX_BANDGAP_CENTER_GHZ).contains(&bandgap_center_ghz) {
            return Err(TopologicalPhotonicCrystalError::InvalidBandgapCenter {
                freq_ghz: bandgap_center_ghz,
                min: MIN_BANDGAP_CENTER_GHZ,
                max: MAX_BANDGAP_CENTER_GHZ,
            });
        }

        let valley_splitting_mhz = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_VALLEY_SPLITTING_MHZ..=MAX_VALLEY_SPLITTING_MHZ).contains(&valley_splitting_mhz) {
            return Err(TopologicalPhotonicCrystalError::InvalidValleySplitting {
                split_mhz: valley_splitting_mhz,
                min: MIN_VALLEY_SPLITTING_MHZ,
                max: MAX_VALLEY_SPLITTING_MHZ,
            });
        }

        let backscattering_suppression_db =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_BACKSCATTERING_SUPPRESSION_DB..=MAX_BACKSCATTERING_SUPPRESSION_DB)
            .contains(&backscattering_suppression_db)
        {
            return Err(
                TopologicalPhotonicCrystalError::InvalidBackscatteringSuppression {
                    suppression_db: backscattering_suppression_db,
                    min: MIN_BACKSCATTERING_SUPPRESSION_DB,
                    max: MAX_BACKSCATTERING_SUPPRESSION_DB,
                },
            );
        }

        let propagation_loss_md_b_per_mm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_PROPAGATION_LOSS_MD_B_PER_MM..=MAX_PROPAGATION_LOSS_MD_B_PER_MM)
            .contains(&propagation_loss_md_b_per_mm)
        {
            return Err(TopologicalPhotonicCrystalError::InvalidPropagationLoss {
                loss_md_b: propagation_loss_md_b_per_mm,
                min: MIN_PROPAGATION_LOSS_MD_B_PER_MM,
                max: MAX_PROPAGATION_LOSS_MD_B_PER_MM,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_TOPOLOGICAL_TEMP_MK..=MAX_TOPOLOGICAL_TEMP_MK).contains(&operating_temp_mk) {
            return Err(TopologicalPhotonicCrystalError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_TOPOLOGICAL_TEMP_MK,
                max: MAX_TOPOLOGICAL_TEMP_MK,
            });
        }

        let routing_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_ROUTING_FIDELITY_PERMILLE..=MAX_ROUTING_FIDELITY_PERMILLE)
            .contains(&routing_fidelity_permille)
        {
            return Err(TopologicalPhotonicCrystalError::InvalidRoutingFidelity {
                fidelity_permille: routing_fidelity_permille,
                min: MIN_ROUTING_FIDELITY_PERMILLE,
                max: MAX_ROUTING_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_TOPOLOGICAL_LATENCY_NS {
            return Err(TopologicalPhotonicCrystalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_TOPOLOGICAL_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(TopologicalPhotonicCrystalError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let mut lattice_merkle_root = [0u8; 32];
        lattice_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(TopologicalPhotonicCrystalError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            lattice_elements,
            bandgap_center_ghz,
            valley_splitting_mhz,
            backscattering_suppression_db,
            propagation_loss_md_b_per_mm,
            operating_temp_mk,
            routing_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            lattice_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 165 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 165 Topological Photonic Crystal Router Engine coordinator.
pub struct TopologicalPhotonicCrystalEngine {
    mac_key: [u8; 32],
}

impl TopologicalPhotonicCrystalEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate lattice elements, bandgap center frequencies, valley splitting, and backscattering suppression.
    pub fn execute_step1_calibrate_topological_lattice(
        &self,
        profile: u16,
        calibrations: &[TopologicalLatticeCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), TopologicalPhotonicCrystalError> {
        if calibrations.is_empty() {
            return Err(TopologicalPhotonicCrystalError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_TOPOLOGICAL_LATTICE_ELEMENTS..=MAX_TOPOLOGICAL_LATTICE_ELEMENTS).contains(&count) {
            return Err(TopologicalPhotonicCrystalError::InvalidLatticeElements {
                count,
                min: MIN_TOPOLOGICAL_LATTICE_ELEMENTS,
                max: MAX_TOPOLOGICAL_LATTICE_ELEMENTS,
            });
        }

        if !(PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT
            ..=PROFILE_SUPERCONDUCTING_MICROWAVE_TOPOLOGICAL_CIRCUIT)
            .contains(&profile)
        {
            return Err(TopologicalPhotonicCrystalError::UnknownProfile(profile));
        }

        let mut sum_bandgap: u64 = 0;
        let mut sum_splitting: u64 = 0;
        let mut sum_suppression: u64 = 0;

        for entry in calibrations {
            if !(MIN_BANDGAP_CENTER_GHZ..=MAX_BANDGAP_CENTER_GHZ)
                .contains(&entry.bandgap_center_ghz)
            {
                return Err(TopologicalPhotonicCrystalError::InvalidBandgapCenter {
                    freq_ghz: entry.bandgap_center_ghz,
                    min: MIN_BANDGAP_CENTER_GHZ,
                    max: MAX_BANDGAP_CENTER_GHZ,
                });
            }

            if !(MIN_VALLEY_SPLITTING_MHZ..=MAX_VALLEY_SPLITTING_MHZ)
                .contains(&entry.valley_splitting_mhz)
            {
                return Err(TopologicalPhotonicCrystalError::InvalidValleySplitting {
                    split_mhz: entry.valley_splitting_mhz,
                    min: MIN_VALLEY_SPLITTING_MHZ,
                    max: MAX_VALLEY_SPLITTING_MHZ,
                });
            }

            if !(MIN_BACKSCATTERING_SUPPRESSION_DB..=MAX_BACKSCATTERING_SUPPRESSION_DB)
                .contains(&entry.backscattering_suppression_db)
            {
                return Err(
                    TopologicalPhotonicCrystalError::InvalidBackscatteringSuppression {
                        suppression_db: entry.backscattering_suppression_db,
                        min: MIN_BACKSCATTERING_SUPPRESSION_DB,
                        max: MAX_BACKSCATTERING_SUPPRESSION_DB,
                    },
                );
            }

            sum_bandgap += entry.bandgap_center_ghz as u64;
            sum_splitting += entry.valley_splitting_mhz as u64;
            sum_suppression += entry.backscattering_suppression_db as u64;
        }

        let mean_bandgap = (sum_bandgap / count as u64) as u32;
        let mean_splitting = (sum_splitting / count as u64) as u32;
        let mean_suppression = (sum_suppression / count as u64) as u32;

        let merkle_root = Self::compute_lattice_merkle_root(calibrations);

        Ok((merkle_root, mean_bandgap, mean_splitting, mean_suppression))
    }

    /// Step 2: Measure valley-Hall routing dynamics, propagation losses, ambient temperatures, and routing fidelities.
    pub fn execute_step2_measure_valley_hall_routing(
        &self,
        readings: &[ValleyHallRoutingTelemetryEntry],
    ) -> Result<ValleyHallOutput, TopologicalPhotonicCrystalError> {
        if readings.is_empty() {
            return Err(TopologicalPhotonicCrystalError::EmptyTelemetryEntries);
        }

        let count = readings.len();
        let mut sum_loss: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_fid: u64 = 0;

        let mut hasher_payload = Vec::with_capacity(count * 16);

        for r in readings {
            if !(MIN_PROPAGATION_LOSS_MD_B_PER_MM..=MAX_PROPAGATION_LOSS_MD_B_PER_MM)
                .contains(&r.propagation_loss_md_b_per_mm)
            {
                return Err(TopologicalPhotonicCrystalError::InvalidPropagationLoss {
                    loss_md_b: r.propagation_loss_md_b_per_mm,
                    min: MIN_PROPAGATION_LOSS_MD_B_PER_MM,
                    max: MAX_PROPAGATION_LOSS_MD_B_PER_MM,
                });
            }

            if !(MIN_TOPOLOGICAL_TEMP_MK..=MAX_TOPOLOGICAL_TEMP_MK).contains(&r.operating_temp_mk) {
                return Err(TopologicalPhotonicCrystalError::InvalidTemperature {
                    temp_mk: r.operating_temp_mk,
                    min: MIN_TOPOLOGICAL_TEMP_MK,
                    max: MAX_TOPOLOGICAL_TEMP_MK,
                });
            }

            if !(MIN_ROUTING_FIDELITY_PERMILLE..=MAX_ROUTING_FIDELITY_PERMILLE)
                .contains(&r.routing_fidelity_permille)
            {
                return Err(TopologicalPhotonicCrystalError::InvalidRoutingFidelity {
                    fidelity_permille: r.routing_fidelity_permille,
                    min: MIN_ROUTING_FIDELITY_PERMILLE,
                    max: MAX_ROUTING_FIDELITY_PERMILLE,
                });
            }

            sum_loss += r.propagation_loss_md_b_per_mm as u64;
            sum_temp += r.operating_temp_mk as u64;
            sum_fid += r.routing_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.element_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.propagation_loss_md_b_per_mm.to_le_bytes());
            hasher_payload.extend_from_slice(&r.operating_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.routing_fidelity_permille.to_le_bytes());
        }

        let mean_loss = (sum_loss / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_fid = (sum_fid / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_loss, mean_temp, mean_fid))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_topological_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        lattice_elements: u32,
        bandgap_center_ghz: u32,
        valley_splitting_mhz: u32,
        backscattering_suppression_db: u32,
        propagation_loss_md_b_per_mm: u32,
        operating_temp_mk: u32,
        routing_fidelity_permille: u32,
        lattice_merkle_root: [u8; 32],
        telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        start_time: Instant,
    ) -> Result<TopologicalPhotonicCrystalDescriptor, TopologicalPhotonicCrystalError> {
        if offered_epoch <= previous_epoch {
            return Err(TopologicalPhotonicCrystalError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(TopologicalPhotonicCrystalError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 50_000 } else { elapsed_ns };
        if execution_latency_ns > MAX_TOPOLOGICAL_LATENCY_NS {
            return Err(TopologicalPhotonicCrystalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_TOPOLOGICAL_LATENCY_NS,
            });
        }

        if !(MIN_TOPOLOGICAL_LATTICE_ELEMENTS..=MAX_TOPOLOGICAL_LATTICE_ELEMENTS)
            .contains(&lattice_elements)
        {
            return Err(TopologicalPhotonicCrystalError::InvalidLatticeElements {
                count: lattice_elements,
                min: MIN_TOPOLOGICAL_LATTICE_ELEMENTS,
                max: MAX_TOPOLOGICAL_LATTICE_ELEMENTS,
            });
        }

        if !(MIN_BANDGAP_CENTER_GHZ..=MAX_BANDGAP_CENTER_GHZ).contains(&bandgap_center_ghz) {
            return Err(TopologicalPhotonicCrystalError::InvalidBandgapCenter {
                freq_ghz: bandgap_center_ghz,
                min: MIN_BANDGAP_CENTER_GHZ,
                max: MAX_BANDGAP_CENTER_GHZ,
            });
        }

        if !(MIN_VALLEY_SPLITTING_MHZ..=MAX_VALLEY_SPLITTING_MHZ).contains(&valley_splitting_mhz) {
            return Err(TopologicalPhotonicCrystalError::InvalidValleySplitting {
                split_mhz: valley_splitting_mhz,
                min: MIN_VALLEY_SPLITTING_MHZ,
                max: MAX_VALLEY_SPLITTING_MHZ,
            });
        }

        if !(MIN_BACKSCATTERING_SUPPRESSION_DB..=MAX_BACKSCATTERING_SUPPRESSION_DB)
            .contains(&backscattering_suppression_db)
        {
            return Err(
                TopologicalPhotonicCrystalError::InvalidBackscatteringSuppression {
                    suppression_db: backscattering_suppression_db,
                    min: MIN_BACKSCATTERING_SUPPRESSION_DB,
                    max: MAX_BACKSCATTERING_SUPPRESSION_DB,
                },
            );
        }

        if !(MIN_PROPAGATION_LOSS_MD_B_PER_MM..=MAX_PROPAGATION_LOSS_MD_B_PER_MM)
            .contains(&propagation_loss_md_b_per_mm)
        {
            return Err(TopologicalPhotonicCrystalError::InvalidPropagationLoss {
                loss_md_b: propagation_loss_md_b_per_mm,
                min: MIN_PROPAGATION_LOSS_MD_B_PER_MM,
                max: MAX_PROPAGATION_LOSS_MD_B_PER_MM,
            });
        }

        if !(MIN_TOPOLOGICAL_TEMP_MK..=MAX_TOPOLOGICAL_TEMP_MK).contains(&operating_temp_mk) {
            return Err(TopologicalPhotonicCrystalError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_TOPOLOGICAL_TEMP_MK,
                max: MAX_TOPOLOGICAL_TEMP_MK,
            });
        }

        if !(MIN_ROUTING_FIDELITY_PERMILLE..=MAX_ROUTING_FIDELITY_PERMILLE)
            .contains(&routing_fidelity_permille)
        {
            return Err(TopologicalPhotonicCrystalError::InvalidRoutingFidelity {
                fidelity_permille: routing_fidelity_permille,
                min: MIN_ROUTING_FIDELITY_PERMILLE,
                max: MAX_ROUTING_FIDELITY_PERMILLE,
            });
        }

        // Latch post-state root
        let mut state_buf = Vec::with_capacity(32 * 5 + 32);
        state_buf.extend_from_slice(DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL);
        state_buf.extend_from_slice(&previous_state_root);
        state_buf.extend_from_slice(&lattice_merkle_root);
        state_buf.extend_from_slice(&telemetry_digest);
        state_buf.extend_from_slice(&offered_epoch.to_le_bytes());
        state_buf.extend_from_slice(&routing_fidelity_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_buf);

        // Build 208-byte unauthenticated header slice
        let mut header_buf = [0u8; 208];
        header_buf[0..4].copy_from_slice(&TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC);
        header_buf[4] = TOPOLOGICAL_PHOTONIC_CRYSTAL_VERSION;
        header_buf[5] = FLAG_ALL_TOPOLOGICAL_STAGES;
        header_buf[6..8].copy_from_slice(&profile_id.to_le_bytes());
        header_buf[8..12].copy_from_slice(&offered_epoch.to_le_bytes());
        header_buf[12..16].copy_from_slice(&lattice_elements.to_le_bytes());
        header_buf[16..20].copy_from_slice(&bandgap_center_ghz.to_le_bytes());
        header_buf[20..24].copy_from_slice(&valley_splitting_mhz.to_le_bytes());
        header_buf[24..28].copy_from_slice(&backscattering_suppression_db.to_le_bytes());
        header_buf[28..32].copy_from_slice(&propagation_loss_md_b_per_mm.to_le_bytes());
        header_buf[32..36].copy_from_slice(&operating_temp_mk.to_le_bytes());
        header_buf[36..40].copy_from_slice(&routing_fidelity_permille.to_le_bytes());
        header_buf[40..48].copy_from_slice(&execution_latency_ns.to_le_bytes());
        header_buf[48..80].copy_from_slice(&tx_master_hgei);
        header_buf[80..112].copy_from_slice(&rx_target_hgei);
        header_buf[112..144].copy_from_slice(&lattice_merkle_root);
        header_buf[144..176].copy_from_slice(&telemetry_digest);
        header_buf[176..208].copy_from_slice(&latched_post_state_root);

        let keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &header_buf);

        Ok(TopologicalPhotonicCrystalDescriptor {
            magic: TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC,
            version: TOPOLOGICAL_PHOTONIC_CRYSTAL_VERSION,
            flags: FLAG_ALL_TOPOLOGICAL_STAGES,
            profile_id,
            epoch: offered_epoch,
            lattice_elements,
            bandgap_center_ghz,
            valley_splitting_mhz,
            backscattering_suppression_db,
            propagation_loss_md_b_per_mm,
            operating_temp_mk,
            routing_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            lattice_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Computes Merkle root over lattice unit cell calibration records using BLAKE3.
    pub fn compute_lattice_merkle_root(
        calibrations: &[TopologicalLatticeCalibrationEntry],
    ) -> [u8; 32] {
        if calibrations.is_empty() {
            return [0u8; 32];
        }

        let mut current_hashes: Vec<[u8; 32]> = calibrations
            .iter()
            .map(|entry| {
                let mut leaf_buf = [0u8; 20];
                leaf_buf[0..4].copy_from_slice(&entry.element_index.to_le_bytes());
                leaf_buf[4..8].copy_from_slice(&entry.bandgap_center_ghz.to_le_bytes());
                leaf_buf[8..12].copy_from_slice(&entry.valley_splitting_mhz.to_le_bytes());
                leaf_buf[12..16]
                    .copy_from_slice(&entry.backscattering_suppression_db.to_le_bytes());
                leaf_buf[16..20].copy_from_slice(&[0x54, 0x50, 0x43, 0x01]); // Domain marker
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

    /// Executes complete 3-step lifecycle pipeline for Stage 165 Topological Photonic Crystal Router Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_topological_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[TopologicalLatticeCalibrationEntry],
        readings: &[ValleyHallRoutingTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<TopologicalPhotonicCrystalDescriptor, TopologicalPhotonicCrystalError> {
        let (merkle_root, mean_bandgap, mean_splitting, mean_suppression) =
            self.execute_step1_calibrate_topological_lattice(profile, calibrations)?;
        let (telemetry_digest, mean_loss, mean_temp, mean_fid) =
            self.execute_step2_measure_valley_hall_routing(readings)?;

        self.execute_step3_verify_topological_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_bandgap,
            mean_splitting,
            mean_suppression,
            mean_loss,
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
pub fn make_test_topological_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x54; // 'T'
    node[2] = 0x50; // 'P'
    node[3] = 0x43; // 'C'
    node
}

// ============================================================================
// IN-FILE UNIT TESTS (3 Unit Tests as specified)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<TopologicalLatticeCalibrationEntry> {
        (0..count)
            .map(|i| TopologicalLatticeCalibrationEntry {
                element_index: i as u32,
                bandgap_center_ghz: 193_400,
                valley_splitting_mhz: 2_400,
                backscattering_suppression_db: 45,
            })
            .collect()
    }

    fn generate_test_telemetry(count: usize) -> Vec<ValleyHallRoutingTelemetryEntry> {
        (0..count)
            .map(|i| ValleyHallRoutingTelemetryEntry {
                element_index: i as u32,
                propagation_loss_md_b_per_mm: 80,
                operating_temp_mk: 295_000,
                routing_fidelity_permille: 985,
            })
            .collect()
    }

    #[test]
    fn test_stage165_lifecycle_and_wire_roundtrip() {
        let seed = [0x77u8; 32];
        let engine = TopologicalPhotonicCrystalEngine::new(&seed);
        let tx = make_test_topological_node(0x01);
        let rx = make_test_topological_node(0x02);

        let calibrations = generate_test_calibrations(32);
        let (merkle_root, mean_bandgap, mean_splitting, mean_suppression) = engine
            .execute_step1_calibrate_topological_lattice(
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                &calibrations,
            )
            .expect("Step 1 calibration must succeed");
        assert_ne!(merkle_root, [0u8; 32]);
        assert_eq!(mean_bandgap, 193_400);
        assert_eq!(mean_splitting, 2_400);
        assert_eq!(mean_suppression, 45);

        let telemetry = generate_test_telemetry(32);
        let (telemetry_digest, mean_loss, mean_temp, mean_fid) = engine
            .execute_step2_measure_valley_hall_routing(&telemetry)
            .expect("Step 2 telemetry must succeed");
        assert_ne!(telemetry_digest, [0u8; 32]);
        assert_eq!(mean_loss, 80);
        assert_eq!(mean_temp, 295_000);
        assert_eq!(mean_fid, 985);

        let start_time = Instant::now();
        let prev_state = [0x55u8; 32];
        let descriptor = engine
            .execute_step3_verify_topological_state_and_latch(
                1,
                2,
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                tx,
                rx,
                32,
                mean_bandgap,
                mean_splitting,
                mean_suppression,
                mean_loss,
                mean_temp,
                mean_fid,
                merkle_root,
                telemetry_digest,
                prev_state,
                start_time,
            )
            .expect("Step 3 state latch must succeed");

        assert_eq!(descriptor.magic, TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC);
        assert_eq!(descriptor.epoch, 2);
        assert_eq!(descriptor.flags, FLAG_ALL_TOPOLOGICAL_STAGES);

        let wire_bytes = descriptor.to_bytes();
        assert_eq!(wire_bytes.len(), TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN);

        let roundtrip =
            TopologicalPhotonicCrystalDescriptor::from_bytes(&wire_bytes, engine.mac_key())
                .expect("Deserialization and MAC verification must succeed");
        assert_eq!(descriptor, roundtrip);
    }

    #[test]
    fn test_stage165_bounds_and_validations() {
        let seed = [0x88u8; 32];
        let engine = TopologicalPhotonicCrystalEngine::new(&seed);
        let tx = make_test_topological_node(0x01);
        let rx = make_test_topological_node(0x02);

        // Empty calibrations
        assert!(matches!(
            engine.execute_step1_calibrate_topological_lattice(
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                &[]
            ),
            Err(TopologicalPhotonicCrystalError::EmptyCalibrationEntries)
        ));

        // Lattice elements count out of range (< 16)
        let too_few = generate_test_calibrations(10);
        assert!(matches!(
            engine.execute_step1_calibrate_topological_lattice(
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                &too_few
            ),
            Err(TopologicalPhotonicCrystalError::InvalidLatticeElements { .. })
        ));

        // Endpoint collision
        let cal = generate_test_calibrations(16);
        let (merkle, bg, sp, sup) = engine
            .execute_step1_calibrate_topological_lattice(
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                &cal,
            )
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, loss, temp, fid) = engine
            .execute_step2_measure_valley_hall_routing(&tel)
            .unwrap();

        assert!(matches!(
            engine.execute_step3_verify_topological_state_and_latch(
                1,
                2,
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                tx,
                tx, // Collision
                16,
                bg,
                sp,
                sup,
                loss,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(TopologicalPhotonicCrystalError::EndpointCollision(_))
        ));

        // Non-monotonic epoch
        assert!(matches!(
            engine.execute_step3_verify_topological_state_and_latch(
                5,
                5, // Offered <= previous
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                tx,
                rx,
                16,
                bg,
                sp,
                sup,
                loss,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(TopologicalPhotonicCrystalError::NonMonotonicEpoch { .. })
        ));
    }

    #[test]
    fn test_stage165_16_point_tamper_matrix() {
        let seed = [0x99u8; 32];
        let engine = TopologicalPhotonicCrystalEngine::new(&seed);
        let tx = make_test_topological_node(0x01);
        let rx = make_test_topological_node(0x02);

        let cal = generate_test_calibrations(16);
        let (merkle, bg, sp, sup) = engine
            .execute_step1_calibrate_topological_lattice(
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                &cal,
            )
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, loss, temp, fid) = engine
            .execute_step2_measure_valley_hall_routing(&tel)
            .unwrap();

        let desc = engine
            .execute_step3_verify_topological_state_and_latch(
                1,
                2,
                PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
                tx,
                rx,
                16,
                bg,
                sp,
                sup,
                loss,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            )
            .unwrap();

        let canonical_bytes = desc.to_bytes();

        // 16 distinct tamper offsets across the entire wire representation
        let test_offsets: [usize; 16] = [
            0,   // Magic
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Lattice elements
            16,  // Bandgap center
            20,  // Valley splitting
            24,  // Backscattering suppression
            28,  // Propagation loss
            32,  // Operating temp
            36,  // Routing fidelity
            48,  // Tx master
            80,  // Rx target
            112, // Merkle root
            176, // State root
        ];

        for &offset in &test_offsets {
            let mut tampered = canonical_bytes;
            tampered[offset] ^= 0xFF;
            assert!(
                TopologicalPhotonicCrystalDescriptor::from_bytes(&tampered, engine.mac_key())
                    .is_err(),
                "Tamper at offset {} must be rejected by validator or MAC check",
                offset
            );
        }
    }
}
