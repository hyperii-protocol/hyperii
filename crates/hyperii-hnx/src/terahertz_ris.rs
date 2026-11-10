#![forbid(unsafe_code)]
//! # Stage 134: Terahertz Reconfigurable Intelligent Surface (RIS) & Holographic Beamforming Mesh Engine
//!
//! Master Specification Chapter 6, 118, Table 6.8 (`CONF-116`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-396`).
//!
//! Provides verifiable sub-terahertz (0.1–1.0 THz) Reconfigurable Intelligent Surface (RIS) metasurface
//! phase-shift configuration, holographic near-field spherical beamforming, and extreme-frequency
//! path-loss compensation across autonomous edge mesh relays. Enforces continuous varactor/PIN diode
//! and graphene plasmonic element phase profiling ($\ge 64$ elements), near-field holographic focal
//! spot synthesis, minimum array factor gain ($\ge 15.0\text{ dB}$ = $150\text{ cB}$), reflectivity
//! power efficiency ($\ge 70.0\%$), strictly monotonic beam epoch ratchet progression, and canonical
//! 240-byte wire descriptors (`HRIS`) authenticated under domain `HYPERII-V3-TERAHERTZ-RIS-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 134 Terahertz RIS & Holographic Beamforming.
pub const DOMAIN_TERAHERTZ_RIS_STR: &str = "HYPERII-V3-TERAHERTZ-RIS-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_TERAHERTZ_RIS: &[u8] = b"HYPERII-V3-TERAHERTZ-RIS-V1";

/// 4-byte wire magic `HRIS` (`[0x48, 0x52, 0x49, 0x53]`).
pub const TERAHERTZ_RIS_MAGIC: [u8; 4] = [0x48, 0x52, 0x49, 0x53];

/// Canonical wire length for `TerahertzRisDescriptor` (240 bytes).
pub const TERAHERTZ_RIS_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const TERAHERTZ_RIS_VERSION: u8 = 1;

/// Stage flag bit 0: Metasurface phase-shift profile and reflection amplitude configured.
pub const FLAG_RIS_ELEMENT_PHASE_TUNED: u8 = 0x01;
/// Stage flag bit 1: Near-field holographic focal point and beam steering vector synthesized.
pub const FLAG_HOLOGRAPHIC_BEAM_FOCUSED: u8 = 0x02;
/// Stage flag bit 2: Cascaded double-path-loss degradation compensated and array factor verified.
pub const FLAG_PATH_LOSS_CANCELLED: u8 = 0x04;
/// Stage flag bit 3: Post-RIS beamforming state root latched and monotonic beam epoch stepped.
pub const FLAG_RIS_MESH_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_TERAHERTZ_RIS_STAGES: u8 = FLAG_RIS_ELEMENT_PHASE_TUNED
    | FLAG_HOLOGRAPHIC_BEAM_FOCUSED
    | FLAG_PATH_LOSS_CANCELLED
    | FLAG_RIS_MESH_LATCHED;

/// Metasurface Profile 1: Continuous varactor diode / PIN diode phase gradient array.
pub const PROFILE_CONTINUOUS_VARACTOR_PIN: u16 = 1;
/// Metasurface Profile 2: Graphene-based plasmonic metasurface for 0.1–1.0 THz band.
pub const PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ: u16 = 2;
/// Metasurface Profile 3: STAR-RIS simultaneous transmitting and reflecting metasurface for full 360° coverage.
pub const PROFILE_SIMULTANEOUS_REFLECT_TRANSMIT: u16 = 3;
/// Metasurface Profile 4: Extremely Large-Scale Metasurface (XL-RIS) holographic near-field spherical focusing.
pub const PROFILE_HOLOGRAPHIC_NEAR_FIELD_MIMO: u16 = 4;

/// Minimum active metasurface elements (`64`).
pub const MIN_RIS_ELEMENTS: u32 = 64;
/// Maximum active metasurface elements (`65,536`).
pub const MAX_RIS_ELEMENTS: u32 = 65_536;

/// Minimum sub-THz carrier frequency in GHz (`100 GHz`).
pub const MIN_CARRIER_FREQUENCY_GHZ: u32 = 100;
/// Maximum sub-THz carrier frequency in GHz (`1,000 GHz` = `1.0 THz`).
pub const MAX_CARRIER_FREQUENCY_GHZ: u32 = 1_000;

/// Minimum holographic array factor gain in centibels (`150 cB` = `15.0 dB`).
pub const MIN_ARRAY_GAIN_CB: u16 = 150;
/// Maximum holographic array factor gain in centibels (`600 cB` = `60.0 dB`).
pub const MAX_ARRAY_GAIN_CB: u16 = 600;

/// Minimum reflection power efficiency in permille (`700` = `70.0%`).
pub const MIN_REFLECTIVITY_EFFICIENCY_PERMILLE: u16 = 700;
/// Maximum reflection power efficiency in permille (`1000` = `100.0%`).
pub const MAX_REFLECTIVITY_EFFICIENCY_PERMILLE: u16 = 1000;

/// Maximum beam steering azimuth/elevation in centidegrees (`18,000 cdeg` = `180.00 deg`).
pub const MAX_BEAM_STEERING_ANGLE_CDEG: i16 = 18_000;

/// Maximum execution latency SLO for THz RIS beamforming lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_TERAHERTZ_RIS_LATENCY_NS: u64 = 10_000_000;

/// Individual RIS metasurface element phase and reflection entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RisElementPhaseEntry {
    /// Zero-based element index in the planar metasurface array.
    pub element_index: u32,
    /// Element phase shift in centidegrees (`0..=36,000 cdeg`, representing 0.00° to 360.00°).
    pub phase_shift_cdeg: u16,
    /// Reflection/transmission power amplitude efficiency in permille (`700..=1000`).
    pub reflection_amplitude_permille: u16,
    /// Element impedance/varactor capacitance state digest.
    pub element_impedance_digest: [u8; 32],
}

/// Near-field holographic focal spot coordinate and intensity entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolographicFocalSpotEntry {
    /// Zero-based focal spot index.
    pub spot_index: u32,
    /// Near-field focal X coordinate in millimeters.
    pub focus_x_mm: i32,
    /// Near-field focal Y coordinate in millimeters.
    pub focus_y_mm: i32,
    /// Near-field focal Z distance in millimeters.
    pub focus_z_mm: i32,
    /// Normalized focal spot intensity in centibels.
    pub spot_intensity_cb: u16,
    /// Spherical wave phase curvature digest.
    pub spherical_wave_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 134 Terahertz RIS Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TerahertzRisDescriptor {
    /// Magic identifier bytes (`HRIS` = `[0x48, 0x52, 0x49, 0x53]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Metasurface profile (`PROFILE_*`, 1..=4).
    pub ris_profile: u16,
    /// Strictly monotonic beam steering epoch counter ($E_{i+1} > E_i$).
    pub beam_epoch: u32,
    /// Active metasurface elements configured ($64..=65{,}536$).
    pub active_elements: u32,
    /// Sub-terahertz carrier frequency in GHz ($100..=1000\text{ GHz}$).
    pub carrier_frequency_ghz: u32,
    /// Holographic array factor beamforming gain in centibels ($\ge 150\text{ cB}$).
    pub array_gain_cb: u16,
    /// Mean reflection power efficiency in permille ($700..=1000$).
    pub reflectivity_permille: u16,
    /// Primary beam steering azimuth angle in centidegrees ($-18{,}000..=18{,}000$).
    pub steering_azimuth_cdeg: i16,
    /// Primary beam steering elevation angle in centidegrees ($-18{,}000..=18{,}000$).
    pub steering_elevation_cdeg: i16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the transmitter node feeding the RIS.
    pub transmitter_node_hgei: [u8; 32],
    /// HGEI identity of the target receiver receiving the reflected/focused beam.
    pub receiver_target_hgei: [u8; 32],
    /// Pairwise Merkle root over all metasurface element phase entries.
    pub element_phase_merkle_root: [u8; 32],
    /// Pairwise Merkle digest over holographic focal spot beam synthesis entries.
    pub holographic_beam_digest: [u8; 32],
    /// Post-RIS beam state root binding previous root and current metasurface configuration.
    pub post_ris_beam_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for TerahertzRisDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerahertzRisDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("ris_profile", &self.ris_profile)
            .field("beam_epoch", &self.beam_epoch)
            .field("active_elements", &self.active_elements)
            .field("carrier_frequency_ghz", &self.carrier_frequency_ghz)
            .field("array_gain_cb", &self.array_gain_cb)
            .field("reflectivity_permille", &self.reflectivity_permille)
            .field("steering_azimuth_cdeg", &self.steering_azimuth_cdeg)
            .field("steering_elevation_cdeg", &self.steering_elevation_cdeg)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .finish()
    }
}

/// Errors emitted during Stage 134 Terahertz RIS operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerahertzRisError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Unknown metasurface profile.
    UnknownRisProfile(u16),
    /// Non-monotonic epoch regression.
    InvalidEpochProgression { previous: u32, attempted: u32 },
    /// Metasurface element count out of bounds.
    InvalidElementCount { count: u32, min: u32, max: u32 },
    /// Carrier frequency out of bounds.
    InvalidCarrierFrequency {
        freq_ghz: u32,
        min_ghz: u32,
        max_ghz: u32,
    },
    /// Array factor gain below threshold.
    InsufficientArrayGain { actual_cb: u16, min_cb: u16 },
    /// Reflectivity efficiency below threshold.
    InsufficientReflectivity {
        actual_permille: u16,
        min_permille: u16,
    },
    /// Element phase shift exceeds 360 degrees.
    ElementPhaseOutOfBounds { element_index: u32, phase_cdeg: u16 },
    /// Beam steering angle out of bounds.
    SteeringAngleOutOfBounds { azimuth: i16, elevation: i16 },
    /// Latency SLO budget exceeded.
    LatencySloExceeded { elapsed_ns: u64, limit_ns: u64 },
    /// Transmitter and receiver nodes are identical.
    IdenticalEndpoints,
    /// Keyed BLAKE3 MAC authentication failed.
    MacVerificationFailed,
    /// Reserved bytes are non-zero.
    NonZeroReservedBytes,
}

impl fmt::Display for TerahertzRisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid terahertz RIS magic: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteFlags(fl) => write!(f, "Incomplete lifecycle flags: 0x{fl:02X}"),
            Self::UnknownRisProfile(p) => write!(f, "Unknown RIS profile: {p}"),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Epoch regression: previous {previous}, attempted {attempted}"
                )
            }
            Self::InvalidElementCount { count, min, max } => {
                write!(f, "Element count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidCarrierFrequency {
                freq_ghz,
                min_ghz,
                max_ghz,
            } => {
                write!(
                    f,
                    "Carrier frequency {freq_ghz} GHz out of bounds [{min_ghz}..={max_ghz}]"
                )
            }
            Self::InsufficientArrayGain { actual_cb, min_cb } => {
                write!(f, "Array gain {actual_cb} cB below minimum {min_cb} cB")
            }
            Self::InsufficientReflectivity {
                actual_permille,
                min_permille,
            } => {
                write!(
                    f,
                    "Reflectivity {actual_permille} permille below minimum {min_permille}"
                )
            }
            Self::ElementPhaseOutOfBounds {
                element_index,
                phase_cdeg,
            } => {
                write!(
                    f,
                    "Element {element_index} phase {phase_cdeg} cdeg exceeds 36,000 cdeg (360 deg)"
                )
            }
            Self::SteeringAngleOutOfBounds { azimuth, elevation } => {
                write!(f, "Steering angles ({azimuth}, {elevation}) out of bounds")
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
            Self::IdenticalEndpoints => write!(f, "Transmitter and receiver cannot be identical"),
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::NonZeroReservedBytes => write!(f, "Reserved bytes must be all zero"),
        }
    }
}

impl std::error::Error for TerahertzRisError {}

impl TerahertzRisDescriptor {
    /// Derives the 32-byte MAC key using BLAKE3 derive_key with endpoints and domain context.
    pub fn derive_mac_key(tx: &[u8; 32], rx: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(tx);
        key_material[32..64].copy_from_slice(rx);
        blake3_derive_key(DOMAIN_TERAHERTZ_RIS_STR, &key_material)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(&self.transmitter_node_hgei, &self.receiver_target_hgei);
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies that the embedded MAC matches the computed keyed hash.
    pub fn verify_mac(&self) -> Result<(), TerahertzRisError> {
        let expected = self.compute_mac();
        if self.mac == expected {
            Ok(())
        } else {
            Err(TerahertzRisError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; TERAHERTZ_RIS_WIRE_LEN] {
        let mut buf = [0u8; TERAHERTZ_RIS_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.ris_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.beam_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.active_elements.to_be_bytes());
        buf[16..20].copy_from_slice(&self.carrier_frequency_ghz.to_be_bytes());
        buf[20..22].copy_from_slice(&self.array_gain_cb.to_be_bytes());
        buf[22..24].copy_from_slice(&self.reflectivity_permille.to_be_bytes());
        buf[24..26].copy_from_slice(&self.steering_azimuth_cdeg.to_be_bytes());
        buf[26..28].copy_from_slice(&self.steering_elevation_cdeg.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.transmitter_node_hgei);
        buf[68..100].copy_from_slice(&self.receiver_target_hgei);
        buf[100..132].copy_from_slice(&self.element_phase_merkle_root);
        buf[132..164].copy_from_slice(&self.holographic_beam_digest);
        buf[164..196].copy_from_slice(&self.post_ris_beam_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(
        bytes: &[u8; TERAHERTZ_RIS_WIRE_LEN],
    ) -> Result<Self, TerahertzRisError> {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != TERAHERTZ_RIS_MAGIC {
            return Err(TerahertzRisError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != TERAHERTZ_RIS_VERSION {
            return Err(TerahertzRisError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_TERAHERTZ_RIS_STAGES {
            return Err(TerahertzRisError::IncompleteFlags(flags));
        }

        let ris_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_CONTINUOUS_VARACTOR_PIN..=PROFILE_HOLOGRAPHIC_NEAR_FIELD_MIMO)
            .contains(&ris_profile)
        {
            return Err(TerahertzRisError::UnknownRisProfile(ris_profile));
        }

        let beam_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let active_elements = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_RIS_ELEMENTS..=MAX_RIS_ELEMENTS).contains(&active_elements) {
            return Err(TerahertzRisError::InvalidElementCount {
                count: active_elements,
                min: MIN_RIS_ELEMENTS,
                max: MAX_RIS_ELEMENTS,
            });
        }

        let carrier_frequency_ghz =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_CARRIER_FREQUENCY_GHZ..=MAX_CARRIER_FREQUENCY_GHZ).contains(&carrier_frequency_ghz)
        {
            return Err(TerahertzRisError::InvalidCarrierFrequency {
                freq_ghz: carrier_frequency_ghz,
                min_ghz: MIN_CARRIER_FREQUENCY_GHZ,
                max_ghz: MAX_CARRIER_FREQUENCY_GHZ,
            });
        }

        let array_gain_cb = u16::from_be_bytes([bytes[20], bytes[21]]);
        if !(MIN_ARRAY_GAIN_CB..=MAX_ARRAY_GAIN_CB).contains(&array_gain_cb) {
            return Err(TerahertzRisError::InsufficientArrayGain {
                actual_cb: array_gain_cb,
                min_cb: MIN_ARRAY_GAIN_CB,
            });
        }

        let reflectivity_permille = u16::from_be_bytes([bytes[22], bytes[23]]);
        if !(MIN_REFLECTIVITY_EFFICIENCY_PERMILLE..=MAX_REFLECTIVITY_EFFICIENCY_PERMILLE)
            .contains(&reflectivity_permille)
        {
            return Err(TerahertzRisError::InsufficientReflectivity {
                actual_permille: reflectivity_permille,
                min_permille: MIN_REFLECTIVITY_EFFICIENCY_PERMILLE,
            });
        }

        let steering_azimuth_cdeg = i16::from_be_bytes([bytes[24], bytes[25]]);
        let steering_elevation_cdeg = i16::from_be_bytes([bytes[26], bytes[27]]);
        if steering_azimuth_cdeg.abs() > MAX_BEAM_STEERING_ANGLE_CDEG
            || steering_elevation_cdeg.abs() > MAX_BEAM_STEERING_ANGLE_CDEG
        {
            return Err(TerahertzRisError::SteeringAngleOutOfBounds {
                azimuth: steering_azimuth_cdeg,
                elevation: steering_elevation_cdeg,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_TERAHERTZ_RIS_LATENCY_NS {
            return Err(TerahertzRisError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                limit_ns: MAX_TERAHERTZ_RIS_LATENCY_NS,
            });
        }

        let mut transmitter_node_hgei = [0u8; 32];
        transmitter_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut receiver_target_hgei = [0u8; 32];
        receiver_target_hgei.copy_from_slice(&bytes[68..100]);

        if transmitter_node_hgei == receiver_target_hgei {
            return Err(TerahertzRisError::IdenticalEndpoints);
        }

        let mut element_phase_merkle_root = [0u8; 32];
        element_phase_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut holographic_beam_digest = [0u8; 32];
        holographic_beam_digest.copy_from_slice(&bytes[132..164]);

        let mut post_ris_beam_state_root = [0u8; 32];
        post_ris_beam_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(TerahertzRisError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            ris_profile,
            beam_epoch,
            active_elements,
            carrier_frequency_ghz,
            array_gain_cb,
            reflectivity_permille,
            steering_azimuth_cdeg,
            steering_elevation_cdeg,
            execution_latency_ns,
            transmitter_node_hgei,
            receiver_target_hgei,
            element_phase_merkle_root,
            holographic_beam_digest,
            post_ris_beam_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Core execution engine for Stage 134 Terahertz RIS Metasurface.
#[derive(Debug)]
pub struct TerahertzRisEngine {
    /// Current monotonic beam epoch counter.
    current_epoch: u32,
    /// Previous post-RIS beam state root.
    previous_state_root: [u8; 32],
}

impl TerahertzRisEngine {
    /// Creates a new engine initialized to a starting epoch.
    pub fn new(initial_epoch: u32) -> Self {
        let initial_root = blake3_hash(b"HYPERII-V3-STAGE134-INITIAL-TERAHERTZ-RIS-ROOT");
        Self {
            current_epoch: initial_epoch,
            previous_state_root: initial_root,
        }
    }

    /// Step 1: Calibrates metasurface element phases and reflectivity and folds into Merkle root.
    pub fn execute_step1_calibrate_metasurface_elements(
        &self,
        ris_profile: u16,
        elements: &[RisElementPhaseEntry],
    ) -> Result<([u8; 32], u16), TerahertzRisError> {
        if !(PROFILE_CONTINUOUS_VARACTOR_PIN..=PROFILE_HOLOGRAPHIC_NEAR_FIELD_MIMO)
            .contains(&ris_profile)
        {
            return Err(TerahertzRisError::UnknownRisProfile(ris_profile));
        }

        let element_count = elements.len() as u32;
        if !(MIN_RIS_ELEMENTS..=MAX_RIS_ELEMENTS).contains(&element_count) {
            return Err(TerahertzRisError::InvalidElementCount {
                count: element_count,
                min: MIN_RIS_ELEMENTS,
                max: MAX_RIS_ELEMENTS,
            });
        }

        let mut total_reflectivity = 0u64;
        let mut leaf_hashes = Vec::with_capacity(elements.len());

        for e in elements {
            if e.phase_shift_cdeg > 36_000 {
                return Err(TerahertzRisError::ElementPhaseOutOfBounds {
                    element_index: e.element_index,
                    phase_cdeg: e.phase_shift_cdeg,
                });
            }

            if e.reflection_amplitude_permille < MIN_REFLECTIVITY_EFFICIENCY_PERMILLE
                || e.reflection_amplitude_permille > MAX_REFLECTIVITY_EFFICIENCY_PERMILLE
            {
                return Err(TerahertzRisError::InsufficientReflectivity {
                    actual_permille: e.reflection_amplitude_permille,
                    min_permille: MIN_REFLECTIVITY_EFFICIENCY_PERMILLE,
                });
            }

            total_reflectivity += e.reflection_amplitude_permille as u64;

            let mut preimage = Vec::with_capacity(40);
            preimage.extend_from_slice(&e.element_index.to_be_bytes());
            preimage.extend_from_slice(&e.phase_shift_cdeg.to_be_bytes());
            preimage.extend_from_slice(&e.reflection_amplitude_permille.to_be_bytes());
            preimage.extend_from_slice(&e.element_impedance_digest);
            leaf_hashes.push(blake3_hash(&preimage));
        }

        let mean_reflectivity = (total_reflectivity / element_count as u64) as u16;

        // Pairwise recursive Merkle folding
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

        Ok((leaf_hashes[0], mean_reflectivity))
    }

    /// Step 2: Synthesizes holographic near-field focal spots and verifies carrier frequency and array factor gain.
    pub fn execute_step2_synthesize_holographic_beam(
        &self,
        focal_spots: &[HolographicFocalSpotEntry],
        carrier_frequency_ghz: u32,
        array_gain_cb: u16,
        steering_azimuth_cdeg: i16,
        steering_elevation_cdeg: i16,
    ) -> Result<[u8; 32], TerahertzRisError> {
        if !(MIN_CARRIER_FREQUENCY_GHZ..=MAX_CARRIER_FREQUENCY_GHZ).contains(&carrier_frequency_ghz)
        {
            return Err(TerahertzRisError::InvalidCarrierFrequency {
                freq_ghz: carrier_frequency_ghz,
                min_ghz: MIN_CARRIER_FREQUENCY_GHZ,
                max_ghz: MAX_CARRIER_FREQUENCY_GHZ,
            });
        }

        if !(MIN_ARRAY_GAIN_CB..=MAX_ARRAY_GAIN_CB).contains(&array_gain_cb) {
            return Err(TerahertzRisError::InsufficientArrayGain {
                actual_cb: array_gain_cb,
                min_cb: MIN_ARRAY_GAIN_CB,
            });
        }

        if steering_azimuth_cdeg.abs() > MAX_BEAM_STEERING_ANGLE_CDEG
            || steering_elevation_cdeg.abs() > MAX_BEAM_STEERING_ANGLE_CDEG
        {
            return Err(TerahertzRisError::SteeringAngleOutOfBounds {
                azimuth: steering_azimuth_cdeg,
                elevation: steering_elevation_cdeg,
            });
        }

        let mut leaf_hashes = Vec::with_capacity(focal_spots.len().max(1));
        for s in focal_spots {
            let mut preimage = Vec::with_capacity(50);
            preimage.extend_from_slice(&s.spot_index.to_be_bytes());
            preimage.extend_from_slice(&s.focus_x_mm.to_be_bytes());
            preimage.extend_from_slice(&s.focus_y_mm.to_be_bytes());
            preimage.extend_from_slice(&s.focus_z_mm.to_be_bytes());
            preimage.extend_from_slice(&s.spot_intensity_cb.to_be_bytes());
            preimage.extend_from_slice(&s.spherical_wave_digest);
            leaf_hashes.push(blake3_hash(&preimage));
        }

        if leaf_hashes.is_empty() {
            leaf_hashes.push(blake3_hash(b"HYPERII-V3-STAGE134-EMPTY-FOCAL-SPOTS"));
        }

        // Pairwise recursive Merkle folding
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

        Ok(leaf_hashes[0])
    }

    /// Step 3: Latches post-RIS beamforming state root, verifies latency SLO, steps epoch, and signs descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_ris_beam_state(
        &mut self,
        new_epoch: u32,
        ris_profile: u16,
        active_elements: u32,
        carrier_frequency_ghz: u32,
        array_gain_cb: u16,
        reflectivity_permille: u16,
        steering_azimuth_cdeg: i16,
        steering_elevation_cdeg: i16,
        tx_node_hgei: &HgeiV3,
        rx_target_hgei: &HgeiV3,
        element_merkle_root: &[u8; 32],
        beam_digest: &[u8; 32],
        start_time: Instant,
    ) -> Result<(TerahertzRisDescriptor, [u8; TERAHERTZ_RIS_WIRE_LEN]), TerahertzRisError> {
        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_TERAHERTZ_RIS_LATENCY_NS {
            return Err(TerahertzRisError::LatencySloExceeded {
                elapsed_ns,
                limit_ns: MAX_TERAHERTZ_RIS_LATENCY_NS,
            });
        }

        if new_epoch <= self.current_epoch {
            return Err(TerahertzRisError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: new_epoch,
            });
        }

        if tx_node_hgei.0 == rx_target_hgei.0 {
            return Err(TerahertzRisError::IdenticalEndpoints);
        }

        // Derive post_ris_beam_state_root
        let mut root_preimage = Vec::with_capacity(168);
        root_preimage.extend_from_slice(&self.previous_state_root);
        root_preimage.extend_from_slice(element_merkle_root);
        root_preimage.extend_from_slice(beam_digest);
        root_preimage.extend_from_slice(&tx_node_hgei.0);
        root_preimage.extend_from_slice(&rx_target_hgei.0);
        root_preimage.extend_from_slice(&new_epoch.to_be_bytes());
        root_preimage.extend_from_slice(&active_elements.to_be_bytes());
        root_preimage.extend_from_slice(&carrier_frequency_ghz.to_be_bytes());
        root_preimage.extend_from_slice(&array_gain_cb.to_be_bytes());
        root_preimage.extend_from_slice(&reflectivity_permille.to_be_bytes());
        root_preimage.extend_from_slice(&steering_azimuth_cdeg.to_be_bytes());
        root_preimage.extend_from_slice(&steering_elevation_cdeg.to_be_bytes());
        let post_state_root = blake3_hash(&root_preimage);

        let mut desc = TerahertzRisDescriptor {
            magic: TERAHERTZ_RIS_MAGIC,
            version: TERAHERTZ_RIS_VERSION,
            flags: FLAG_ALL_TERAHERTZ_RIS_STAGES,
            ris_profile,
            beam_epoch: new_epoch,
            active_elements,
            carrier_frequency_ghz,
            array_gain_cb,
            reflectivity_permille,
            steering_azimuth_cdeg,
            steering_elevation_cdeg,
            execution_latency_ns: elapsed_ns,
            transmitter_node_hgei: tx_node_hgei.0,
            receiver_target_hgei: rx_target_hgei.0,
            element_phase_merkle_root: *element_merkle_root,
            holographic_beam_digest: *beam_digest,
            post_ris_beam_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();

        self.current_epoch = new_epoch;
        self.previous_state_root = post_state_root;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full composite execution helper executing Steps 1, 2, and 3.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_terahertz_ris(
        &mut self,
        new_epoch: u32,
        ris_profile: u16,
        elements: &[RisElementPhaseEntry],
        focal_spots: &[HolographicFocalSpotEntry],
        carrier_frequency_ghz: u32,
        array_gain_cb: u16,
        steering_azimuth_cdeg: i16,
        steering_elevation_cdeg: i16,
        tx_node_hgei: &HgeiV3,
        rx_target_hgei: &HgeiV3,
    ) -> Result<(TerahertzRisDescriptor, [u8; TERAHERTZ_RIS_WIRE_LEN]), TerahertzRisError> {
        let start_time = Instant::now();

        let (element_root, mean_reflectivity) =
            self.execute_step1_calibrate_metasurface_elements(ris_profile, elements)?;
        let beam_digest = self.execute_step2_synthesize_holographic_beam(
            focal_spots,
            carrier_frequency_ghz,
            array_gain_cb,
            steering_azimuth_cdeg,
            steering_elevation_cdeg,
        )?;

        self.execute_step3_latch_ris_beam_state(
            new_epoch,
            ris_profile,
            elements.len() as u32,
            carrier_frequency_ghz,
            array_gain_cb,
            mean_reflectivity,
            steering_azimuth_cdeg,
            steering_elevation_cdeg,
            tx_node_hgei,
            rx_target_hgei,
            &element_root,
            &beam_digest,
            start_time,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_hgei(byte: u8) -> HgeiV3 {
        HgeiV3([byte; 32])
    }

    fn sample_elements(count: usize) -> Vec<RisElementPhaseEntry> {
        (0..count)
            .map(|i| RisElementPhaseEntry {
                element_index: i as u32,
                phase_shift_cdeg: ((i as u16 * 500) % 36000),
                reflection_amplitude_permille: 920,
                element_impedance_digest: [(((i + 1) * 19) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_focal_spots(count: usize) -> Vec<HolographicFocalSpotEntry> {
        (0..count)
            .map(|i| HolographicFocalSpotEntry {
                spot_index: i as u32,
                focus_x_mm: 100 * (i as i32),
                focus_y_mm: -50 * (i as i32),
                focus_z_mm: 1500,
                spot_intensity_cb: 280,
                spherical_wave_digest: [(((i + 1) * 29) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn unit_stage134_terahertz_ris_wire_codec_and_tamper_rejection() {
        let mut engine = TerahertzRisEngine::new(10);
        let tx = dummy_hgei(0x11);
        let rx = dummy_hgei(0x22);
        let elements = sample_elements(64);
        let focal_spots = sample_focal_spots(4);

        let (desc, wire) = engine
            .execute_full_terahertz_ris(
                11,
                PROFILE_CONTINUOUS_VARACTOR_PIN,
                &elements,
                &focal_spots,
                300,  // 300 GHz
                250,  // 25.0 dB
                4500, // +45.00 deg
                1500, // +15.00 deg
                &tx,
                &rx,
            )
            .expect("full ris execution");

        assert_eq!(wire.len(), TERAHERTZ_RIS_WIRE_LEN);
        assert_eq!(desc.magic, TERAHERTZ_RIS_MAGIC);
        assert_eq!(desc.beam_epoch, 11);
        assert_eq!(desc.active_elements, 64);
        assert_eq!(desc.carrier_frequency_ghz, 300);
        assert_eq!(desc.array_gain_cb, 250);
        assert_eq!(desc.reflectivity_permille, 920);

        let decoded = TerahertzRisDescriptor::from_wire_bytes(&wire).expect("valid decode");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection check
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 22, 24, 26, 36, 68, 100, 132, 208];
        for offset in tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            assert!(
                TerahertzRisDescriptor::from_wire_bytes(&tampered).is_err(),
                "Tamper at byte offset {offset} must fail deserialization"
            );
        }
    }

    #[test]
    fn unit_stage134_frequency_gain_and_element_bounds() {
        let mut engine = TerahertzRisEngine::new(5);
        let tx = dummy_hgei(0x33);
        let rx = dummy_hgei(0x44);
        let focal_spots = sample_focal_spots(2);

        // Sub-threshold frequency rejection
        let elements = sample_elements(64);
        let res_freq = engine.execute_full_terahertz_ris(
            6,
            PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ,
            &elements,
            &focal_spots,
            50, // < 100 GHz
            200,
            0,
            0,
            &tx,
            &rx,
        );
        assert!(matches!(
            res_freq,
            Err(TerahertzRisError::InvalidCarrierFrequency { .. })
        ));

        // Sub-threshold array factor gain rejection
        let res_gain = engine.execute_full_terahertz_ris(
            6,
            PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ,
            &elements,
            &focal_spots,
            300,
            120, // < 150 cB
            0,
            0,
            &tx,
            &rx,
        );
        assert!(matches!(
            res_gain,
            Err(TerahertzRisError::InsufficientArrayGain { .. })
        ));

        // Insufficient elements rejection
        let few_elements = sample_elements(32); // < 64
        let res_elements = engine.execute_full_terahertz_ris(
            6,
            PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ,
            &few_elements,
            &focal_spots,
            300,
            200,
            0,
            0,
            &tx,
            &rx,
        );
        assert!(matches!(
            res_elements,
            Err(TerahertzRisError::InvalidElementCount { .. })
        ));
    }

    #[test]
    fn unit_stage134_epoch_regression_and_endpoint_collision() {
        let mut engine = TerahertzRisEngine::new(20);
        let tx = dummy_hgei(0x55);
        let rx = dummy_hgei(0x66);
        let elements = sample_elements(64);
        let focal_spots = sample_focal_spots(2);

        // Epoch regression
        let err_epoch = engine.execute_full_terahertz_ris(
            20, // Equal to current
            PROFILE_SIMULTANEOUS_REFLECT_TRANSMIT,
            &elements,
            &focal_spots,
            300,
            200,
            0,
            0,
            &tx,
            &rx,
        );
        assert!(matches!(
            err_epoch,
            Err(TerahertzRisError::InvalidEpochProgression { .. })
        ));

        // Endpoint collision
        let err_collision = engine.execute_full_terahertz_ris(
            21,
            PROFILE_SIMULTANEOUS_REFLECT_TRANSMIT,
            &elements,
            &focal_spots,
            300,
            200,
            0,
            0,
            &tx,
            &tx, // Identical
        );
        assert_eq!(
            err_collision.unwrap_err(),
            TerahertzRisError::IdenticalEndpoints
        );
    }
}
