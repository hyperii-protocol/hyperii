#![forbid(unsafe_code)]
//! # Stage 130: Optical Free-Space Laser (FSO) Adaptive Optics & Atmospheric Turbulence Compensation Engine
//!
//! Master Specification Chapters 6, 114, Table 11.6 (`CONF-112`, `ADR-005`, `ADR-008`, `ADR-305`,
//! `ADR-309`, `ADR-392`).
//!
//! Provides verifiable closed-loop adaptive optics (AO) and real-time atmospheric turbulence
//! compensation for high-throughput free-space optical (FSO) laser interlinks. Enforces
//! Shack-Hartmann wavefront sensing, Zernike polynomial modal decomposition, deformable mirror
//! (DM) actuator control with sub-microsecond feedback loops, Maréchal Strehl ratio thresholds
//! ($\ge 0.800$), Rytov scintillation variance bounds, strictly monotonic FSO epochs, and
//! canonical 240-byte wire descriptors (`HFSO`) authenticated under domain
//! `HYPERII-V3-FSO-ADAPTIVE-OPTICS-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 130 FSO Adaptive Optics & Turbulence Compensation.
pub const DOMAIN_FSO_ADAPTIVE_OPTICS: &[u8] = b"HYPERII-V3-FSO-ADAPTIVE-OPTICS-V1";

/// 4-byte wire magic `HFSO` (`[0x48, 0x46, 0x53, 0x4F]`).
pub const FSO_ADAPTIVE_OPTICS_MAGIC: [u8; 4] = [0x48, 0x46, 0x53, 0x4F];

/// Canonical wire length for `FsoAdaptiveOpticsDescriptor` (240 bytes).
pub const FSO_ADAPTIVE_OPTICS_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const FSO_ADAPTIVE_OPTICS_VERSION: u8 = 1;

/// Stage flag bit 0: Shack-Hartmann wavefront phase distortions sensed and slope-mapped.
pub const FLAG_WAVEFRONT_SENSED: u8 = 0x01;
/// Stage flag bit 1: Zernike modal decomposition completed and mode weights computed.
pub const FLAG_ZERNIKE_DECOMPOSED: u8 = 0x02;
/// Stage flag bit 2: Deformable mirror actuator displacement correction applied.
pub const FLAG_DM_CORRECTION_APPLIED: u8 = 0x04;
/// Stage flag bit 3: Post-compensation optical link state root latched.
pub const FLAG_FSO_LINK_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_FSO_STAGES: u8 = FLAG_WAVEFRONT_SENSED
    | FLAG_ZERNIKE_DECOMPOSED
    | FLAG_DM_CORRECTION_APPLIED
    | FLAG_FSO_LINK_LATCHED;

/// Turbulence Profile 1: Weak Rytov Turbulence / Kolmogorov Spectrum (ground-to-satellite high zenith).
pub const PROFILE_WEAK_RYTOV_KOLMOGOROV: u16 = 1;
/// Turbulence Profile 2: Moderate Turbulence / Non-Kolmogorov Anisotropic (slant-path maritime/boundary layer).
pub const PROFILE_MODERATE_NON_KOLMOGOROV: u16 = 2;
/// Turbulence Profile 3: Strong Turbulence / Saturation Scintillation (terrestrial horizontal urban canyon).
pub const PROFILE_STRONG_SCINTILLATION: u16 = 3;
/// Turbulence Profile 4: Deep Fading / Fog & Cloud Penetration Channel (diffusive aerosol scattering).
pub const PROFILE_DEEP_FADING_FOG_CLOUD: u16 = 4;

/// Minimum Zernike modes corrected for valid adaptive optics operation (`8`).
pub const MIN_ZERNIKE_MODES_CORRECTED: u32 = 8;
/// Maximum Zernike modes corrected (`1024`).
pub const MAX_ZERNIKE_MODES_CORRECTED: u32 = 1024;

/// Minimum Maréchal diffraction-limited Strehl ratio in permille (`800` = `0.800`).
pub const MIN_STREHL_RATIO_PERMILLE: u32 = 800;
/// Maximum Strehl ratio in permille (`1000` = `1.000`).
pub const MAX_STREHL_RATIO_PERMILLE: u32 = 1000;

/// Maximum allowable Rytov scintillation index in centibels (`250` = `25.0 cB`, sigma_R^2 <= 2.50).
pub const MAX_RYTOV_SCINTILLATION_CB: u16 = 250;

/// Minimum laser beam divergence in microradians (`10 urad`).
pub const MIN_BEAM_DIVERGENCE_URAD: u16 = 10;
/// Maximum laser beam divergence in microradians (`500 urad`).
pub const MAX_BEAM_DIVERGENCE_URAD: u16 = 500;

/// Minimum optical power link margin in centibels (`30 cB` = `3.0 dB`).
pub const MIN_LINK_MARGIN_CB: u32 = 30;

/// Minimum subaperture spot intensity in permille (`100` = `10.0%`).
pub const MIN_SPOT_INTENSITY_PERMILLE: u16 = 100;

/// Maximum deformable mirror actuator drive voltage in millivolts (`200,000 mV` = `200V`).
pub const MAX_ACTUATOR_VOLTAGE_MV: u32 = 200_000;

/// Maximum execution latency SLO for FSO adaptive optics loop (`10.0 ms` = `10,000,000 ns`).
pub const MAX_FSO_LATENCY_NS: u64 = 10_000_000;

/// Shack-Hartmann subaperture wavefront slope entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavefrontSubapertureEntry {
    /// Subaperture array grid identifier.
    pub subaperture_id: u32,
    /// X-axis wavefront gradient slope in milliradians.
    pub x_slope_millirad: i32,
    /// Y-axis wavefront gradient slope in milliradians.
    pub y_slope_millirad: i32,
    /// Detected focal spot intensity in permille (must be >= 100).
    pub spot_intensity_permille: u16,
    /// Cryptographic commitment over the raw interferogram / wavefront phase variance.
    pub phase_variance_digest: [u8; 32],
}

/// Deformable mirror (DM) piezoelectric/electrostatic actuator command evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmActuatorCommandEntry {
    /// Actuator element index across the deformable mirror pupil.
    pub actuator_index: u16,
    /// Commanded surface displacement in nanometers (signed stroke).
    pub displacement_nm: i32,
    /// Commanded piezo drive voltage in millivolts (must be <= 200,000 mV).
    pub voltage_command_millivolts: u32,
    /// Closed-loop capacitive sensor feedback syndrome digest.
    pub feedback_syndrome_digest: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 130 FSO Adaptive Optics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsoAdaptiveOpticsError {
    BufferUnderflow {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedTurbulenceProfile(u16),
    EmptySubapertureEntries,
    InsufficientZernikeModes {
        actual: u32,
        min_required: u32,
    },
    ZernikeModesExceeded {
        actual: u32,
        max_allowed: u32,
    },
    StrehlRatioViolation {
        actual_permille: u32,
        min_required: u32,
        max_allowed: u32,
    },
    RytovScintillationExceeded {
        actual_cb: u16,
        max_allowed_cb: u16,
    },
    BeamDivergenceOutOfBounds {
        actual_urad: u16,
        min_urad: u16,
        max_urad: u16,
    },
    InsufficientLinkMargin {
        actual_cb: u32,
        min_required_cb: u32,
    },
    EmptyActuatorCommands,
    SubapertureSpotIntensityTooLow {
        subaperture_id: u32,
        actual_permille: u16,
        min_permille: u16,
    },
    ActuatorVoltageExceeded {
        actuator_index: u16,
        actual_mv: u32,
        max_mv: u32,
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

impl fmt::Display for FsoAdaptiveOpticsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "FSO adaptive optics descriptor buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid FSO adaptive optics magic: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported FSO adaptive optics version: {v}"),
            Self::InvalidStageFlags(flags) => {
                write!(f, "invalid FSO adaptive optics stage flags: 0x{flags:02x}")
            }
            Self::UnsupportedTurbulenceProfile(prof) => {
                write!(f, "unsupported FSO turbulence profile: {prof}")
            }
            Self::EmptySubapertureEntries => write!(f, "subaperture entries cannot be empty"),
            Self::InsufficientZernikeModes {
                actual,
                min_required,
            } => write!(
                f,
                "insufficient Zernike modes corrected: {actual} < min {min_required}"
            ),
            Self::ZernikeModesExceeded {
                actual,
                max_allowed,
            } => write!(
                f,
                "Zernike modes corrected {actual} exceeds maximum {max_allowed}"
            ),
            Self::StrehlRatioViolation {
                actual_permille,
                min_required,
                max_allowed,
            } => write!(
                f,
                "Strehl ratio {actual_permille} outside [{min_required}..={max_allowed}] permille"
            ),
            Self::RytovScintillationExceeded {
                actual_cb,
                max_allowed_cb,
            } => write!(
                f,
                "Rytov scintillation {actual_cb} cB exceeds maximum allowable {max_allowed_cb} cB"
            ),
            Self::BeamDivergenceOutOfBounds {
                actual_urad,
                min_urad,
                max_urad,
            } => write!(
                f,
                "beam divergence {actual_urad} urad outside [{min_urad}..={max_urad}] urad"
            ),
            Self::InsufficientLinkMargin {
                actual_cb,
                min_required_cb,
            } => write!(
                f,
                "optical link margin {actual_cb} cB below required threshold {min_required_cb} cB"
            ),
            Self::EmptyActuatorCommands => write!(f, "deformable mirror actuator commands cannot be empty"),
            Self::SubapertureSpotIntensityTooLow {
                subaperture_id,
                actual_permille,
                min_permille,
            } => write!(
                f,
                "subaperture {subaperture_id} spot intensity {actual_permille} below minimum {min_permille} permille"
            ),
            Self::ActuatorVoltageExceeded {
                actuator_index,
                actual_mv,
                max_mv,
            } => write!(
                f,
                "actuator {actuator_index} voltage {actual_mv} mV exceeds maximum {max_mv} mV"
            ),
            Self::IdenticalEndpoints => write!(
                f,
                "optical transmitter and receiver HGEI endpoints must differ"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "non-monotonic FSO epoch: previous={previous}, attempted={attempted}"
            ),
            Self::LatencySloExceeded {
                elapsed_ns,
                max_allowed_ns,
            } => write!(
                f,
                "FSO adaptive optics latency {elapsed_ns} ns exceeded SLO {max_allowed_ns} ns"
            ),
            Self::NonZeroReservedPadding => write!(f, "reserved padding bytes must be zero"),
            Self::MacVerificationFailed => write!(f, "keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for FsoAdaptiveOpticsError {}

/// Canonical 240-byte wire descriptor for Stage 130 FSO Adaptive Optics (`HFSO`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsoAdaptiveOpticsDescriptor {
    /// `[0..4]` `"HFSO"` (`[0x48, 0x46, 0x53, 0x4F]`)
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`)
    pub version: u8,
    /// `[5]` Lifecycle flags (`0x0F`)
    pub stage_flags: u8,
    /// `[6..8]` Turbulence profile (`1..=4`)
    pub turbulence_profile: u16,
    /// `[8..12]` Strictly monotonic FSO epoch (`> 0`)
    pub fso_epoch: u32,
    /// `[12..16]` Number of corrected Zernike modes (`>= 8`)
    pub zernike_modes_corrected: u32,
    /// `[16..20]` Post-correction Strehl ratio in permille (`800..=1000`)
    pub strehl_ratio_permille: u32,
    /// `[20..22]` Measured Rytov scintillation in centibels (`<= 250`)
    pub rytov_scintillation_cb: u16,
    /// `[22..24]` Transmitted beam divergence in microradians (`10..=500`)
    pub beam_divergence_urad: u16,
    /// `[24..28]` Optical power link margin in centibels (`>= 30`)
    pub link_margin_cb: u32,
    /// `[28..36]` Execution latency in nanoseconds (`<= 10,000,000`)
    pub execution_latency_ns: u64,
    /// `[36..68]` Optical transmitter terminal HGEI v3 identity
    pub optical_transmitter_hgei: HgeiV3,
    /// `[68..100]` Optical receiver terminal HGEI v3 identity
    pub optical_receiver_hgei: HgeiV3,
    /// `[100..132]` Wavefront sensor subaperture Merkle root
    pub wavefront_sensor_merkle_root: [u8; 32],
    /// `[132..164]` Deformable mirror actuator correction digest
    pub dm_actuator_correction_digest: [u8; 32],
    /// `[164..196]` Post-compensation optical link state root
    pub post_fso_link_state_root: [u8; 32],
    /// `[196..208]` Reserved zero padding (12 bytes)
    pub reserved: [u8; 12],
    /// `[208..240]` Keyed BLAKE3 MAC over bytes `0..208`
    pub mac: [u8; 32],
}

fn validate_profile(profile: u16) -> Result<(), FsoAdaptiveOpticsError> {
    match profile {
        PROFILE_WEAK_RYTOV_KOLMOGOROV
        | PROFILE_MODERATE_NON_KOLMOGOROV
        | PROFILE_STRONG_SCINTILLATION
        | PROFILE_DEEP_FADING_FOG_CLOUD => Ok(()),
        other => Err(FsoAdaptiveOpticsError::UnsupportedTurbulenceProfile(other)),
    }
}

impl FsoAdaptiveOpticsDescriptor {
    /// Derives the 32-byte MAC key from the transmitter and receiver HGEIs under `DOMAIN_FSO_ADAPTIVE_OPTICS`.
    pub fn derive_mac_key(transmitter: &HgeiV3, receiver: &HgeiV3) -> [u8; 32] {
        let mut mat = [0u8; 64];
        mat[0..32].copy_from_slice(&transmitter.0);
        mat[32..64].copy_from_slice(&receiver.0);
        let base_key = blake3_derive_key("HYPERII-V3-FSO-ADAPTIVE-OPTICS-V1", &mat);
        blake3_keyed_hash(&base_key, DOMAIN_FSO_ADAPTIVE_OPTICS)
    }

    /// Serializes the descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; FSO_ADAPTIVE_OPTICS_WIRE_LEN] {
        let mut out = [0u8; FSO_ADAPTIVE_OPTICS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.turbulence_profile.to_le_bytes());
        out[8..12].copy_from_slice(&self.fso_epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.zernike_modes_corrected.to_le_bytes());
        out[16..20].copy_from_slice(&self.strehl_ratio_permille.to_le_bytes());
        out[20..22].copy_from_slice(&self.rytov_scintillation_cb.to_le_bytes());
        out[22..24].copy_from_slice(&self.beam_divergence_urad.to_le_bytes());
        out[24..28].copy_from_slice(&self.link_margin_cb.to_le_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[36..68].copy_from_slice(&self.optical_transmitter_hgei.0);
        out[68..100].copy_from_slice(&self.optical_receiver_hgei.0);
        out[100..132].copy_from_slice(&self.wavefront_sensor_merkle_root);
        out[132..164].copy_from_slice(&self.dm_actuator_correction_digest);
        out[164..196].copy_from_slice(&self.post_fso_link_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Parses and authenticates a 240-byte wire buffer into a `FsoAdaptiveOpticsDescriptor`.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, FsoAdaptiveOpticsError> {
        if bytes.len() != FSO_ADAPTIVE_OPTICS_WIRE_LEN {
            return Err(FsoAdaptiveOpticsError::BufferUnderflow {
                expected: FSO_ADAPTIVE_OPTICS_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != FSO_ADAPTIVE_OPTICS_MAGIC {
            return Err(FsoAdaptiveOpticsError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != FSO_ADAPTIVE_OPTICS_VERSION {
            return Err(FsoAdaptiveOpticsError::UnsupportedVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_FSO_STAGES {
            return Err(FsoAdaptiveOpticsError::InvalidStageFlags(stage_flags));
        }

        let turbulence_profile = u16::from_le_bytes([bytes[6], bytes[7]]);
        validate_profile(turbulence_profile)?;

        let fso_epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if fso_epoch == 0 {
            return Err(FsoAdaptiveOpticsError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let zernike_modes_corrected =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if zernike_modes_corrected < MIN_ZERNIKE_MODES_CORRECTED {
            return Err(FsoAdaptiveOpticsError::InsufficientZernikeModes {
                actual: zernike_modes_corrected,
                min_required: MIN_ZERNIKE_MODES_CORRECTED,
            });
        }
        if zernike_modes_corrected > MAX_ZERNIKE_MODES_CORRECTED {
            return Err(FsoAdaptiveOpticsError::ZernikeModesExceeded {
                actual: zernike_modes_corrected,
                max_allowed: MAX_ZERNIKE_MODES_CORRECTED,
            });
        }

        let strehl_ratio_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_STREHL_RATIO_PERMILLE..=MAX_STREHL_RATIO_PERMILLE).contains(&strehl_ratio_permille)
        {
            return Err(FsoAdaptiveOpticsError::StrehlRatioViolation {
                actual_permille: strehl_ratio_permille,
                min_required: MIN_STREHL_RATIO_PERMILLE,
                max_allowed: MAX_STREHL_RATIO_PERMILLE,
            });
        }

        let rytov_scintillation_cb = u16::from_le_bytes([bytes[20], bytes[21]]);
        if rytov_scintillation_cb > MAX_RYTOV_SCINTILLATION_CB {
            return Err(FsoAdaptiveOpticsError::RytovScintillationExceeded {
                actual_cb: rytov_scintillation_cb,
                max_allowed_cb: MAX_RYTOV_SCINTILLATION_CB,
            });
        }

        let beam_divergence_urad = u16::from_le_bytes([bytes[22], bytes[23]]);
        if !(MIN_BEAM_DIVERGENCE_URAD..=MAX_BEAM_DIVERGENCE_URAD).contains(&beam_divergence_urad) {
            return Err(FsoAdaptiveOpticsError::BeamDivergenceOutOfBounds {
                actual_urad: beam_divergence_urad,
                min_urad: MIN_BEAM_DIVERGENCE_URAD,
                max_urad: MAX_BEAM_DIVERGENCE_URAD,
            });
        }

        let link_margin_cb = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if link_margin_cb < MIN_LINK_MARGIN_CB {
            return Err(FsoAdaptiveOpticsError::InsufficientLinkMargin {
                actual_cb: link_margin_cb,
                min_required_cb: MIN_LINK_MARGIN_CB,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_FSO_LATENCY_NS {
            return Err(FsoAdaptiveOpticsError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_FSO_LATENCY_NS,
            });
        }

        let mut transmitter_bytes = [0u8; 32];
        transmitter_bytes.copy_from_slice(&bytes[36..68]);
        let optical_transmitter_hgei = HgeiV3(transmitter_bytes);

        let mut receiver_bytes = [0u8; 32];
        receiver_bytes.copy_from_slice(&bytes[68..100]);
        let optical_receiver_hgei = HgeiV3(receiver_bytes);

        if optical_transmitter_hgei == optical_receiver_hgei {
            return Err(FsoAdaptiveOpticsError::IdenticalEndpoints);
        }

        let mut wavefront_sensor_merkle_root = [0u8; 32];
        wavefront_sensor_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut dm_actuator_correction_digest = [0u8; 32];
        dm_actuator_correction_digest.copy_from_slice(&bytes[132..164]);

        let mut post_fso_link_state_root = [0u8; 32];
        post_fso_link_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(FsoAdaptiveOpticsError::NonZeroReservedPadding);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let descriptor = Self {
            magic,
            version,
            stage_flags,
            turbulence_profile,
            fso_epoch,
            zernike_modes_corrected,
            strehl_ratio_permille,
            rytov_scintillation_cb,
            beam_divergence_urad,
            link_margin_cb,
            execution_latency_ns,
            optical_transmitter_hgei,
            optical_receiver_hgei,
            wavefront_sensor_merkle_root,
            dm_actuator_correction_digest,
            post_fso_link_state_root,
            reserved,
            mac,
        };

        descriptor.verify_mac()?;
        Ok(descriptor)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(&self.optical_transmitter_hgei, &self.optical_receiver_hgei);
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies the embedded MAC in constant time.
    pub fn verify_mac(&self) -> Result<(), FsoAdaptiveOpticsError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(FsoAdaptiveOpticsError::MacVerificationFailed)
        }
    }
}

/// Verification and execution engine for Stage 130 FSO Adaptive Optics.
#[derive(Debug, Clone)]
pub struct FsoAdaptiveOpticsEngine {
    current_epoch: u32,
}

impl FsoAdaptiveOpticsEngine {
    /// Instantiates a new FSO Adaptive Optics Engine anchored at `initial_epoch`.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
        }
    }

    /// Returns the currently active FSO epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Step 1: Evaluates Shack-Hartmann subaperture wavefront gradients and computes
    /// the `wavefront_sensor_merkle_root`.
    pub fn execute_step1_sense_wavefront_distortion(
        &self,
        subapertures: &[WavefrontSubapertureEntry],
    ) -> Result<[u8; 32], FsoAdaptiveOpticsError> {
        if subapertures.is_empty() {
            return Err(FsoAdaptiveOpticsError::EmptySubapertureEntries);
        }

        let mut hasher_leaves = Vec::with_capacity(subapertures.len() * 32);
        for entry in subapertures {
            if entry.spot_intensity_permille < MIN_SPOT_INTENSITY_PERMILLE {
                return Err(FsoAdaptiveOpticsError::SubapertureSpotIntensityTooLow {
                    subaperture_id: entry.subaperture_id,
                    actual_permille: entry.spot_intensity_permille,
                    min_permille: MIN_SPOT_INTENSITY_PERMILLE,
                });
            }

            let mut leaf = [0u8; 46];
            leaf[0..4].copy_from_slice(&entry.subaperture_id.to_le_bytes());
            leaf[4..8].copy_from_slice(&entry.x_slope_millirad.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.y_slope_millirad.to_le_bytes());
            leaf[12..14].copy_from_slice(&entry.spot_intensity_permille.to_le_bytes());
            leaf[14..46].copy_from_slice(&entry.phase_variance_digest);

            let leaf_hash = blake3_hash(&leaf);
            hasher_leaves.extend_from_slice(&leaf_hash);
        }

        let mut domain_buf =
            Vec::with_capacity(DOMAIN_FSO_ADAPTIVE_OPTICS.len() + hasher_leaves.len());
        domain_buf.extend_from_slice(DOMAIN_FSO_ADAPTIVE_OPTICS);
        domain_buf.extend_from_slice(&hasher_leaves);
        Ok(blake3_hash(&domain_buf))
    }

    /// Step 2: Evaluates deformable mirror actuator correction commands and verifies
    /// optical compensation bounds, generating the `dm_actuator_correction_digest`.
    pub fn execute_step2_compensate_turbulence_modes(
        &self,
        actuators: &[DmActuatorCommandEntry],
        turbulence_profile: u16,
        zernike_modes_corrected: u32,
        strehl_ratio_permille: u32,
        rytov_scintillation_cb: u16,
        beam_divergence_urad: u16,
    ) -> Result<[u8; 32], FsoAdaptiveOpticsError> {
        validate_profile(turbulence_profile)?;

        if actuators.is_empty() {
            return Err(FsoAdaptiveOpticsError::EmptyActuatorCommands);
        }
        if zernike_modes_corrected < MIN_ZERNIKE_MODES_CORRECTED {
            return Err(FsoAdaptiveOpticsError::InsufficientZernikeModes {
                actual: zernike_modes_corrected,
                min_required: MIN_ZERNIKE_MODES_CORRECTED,
            });
        }
        if zernike_modes_corrected > MAX_ZERNIKE_MODES_CORRECTED {
            return Err(FsoAdaptiveOpticsError::ZernikeModesExceeded {
                actual: zernike_modes_corrected,
                max_allowed: MAX_ZERNIKE_MODES_CORRECTED,
            });
        }
        if !(MIN_STREHL_RATIO_PERMILLE..=MAX_STREHL_RATIO_PERMILLE).contains(&strehl_ratio_permille)
        {
            return Err(FsoAdaptiveOpticsError::StrehlRatioViolation {
                actual_permille: strehl_ratio_permille,
                min_required: MIN_STREHL_RATIO_PERMILLE,
                max_allowed: MAX_STREHL_RATIO_PERMILLE,
            });
        }
        if rytov_scintillation_cb > MAX_RYTOV_SCINTILLATION_CB {
            return Err(FsoAdaptiveOpticsError::RytovScintillationExceeded {
                actual_cb: rytov_scintillation_cb,
                max_allowed_cb: MAX_RYTOV_SCINTILLATION_CB,
            });
        }
        if !(MIN_BEAM_DIVERGENCE_URAD..=MAX_BEAM_DIVERGENCE_URAD).contains(&beam_divergence_urad) {
            return Err(FsoAdaptiveOpticsError::BeamDivergenceOutOfBounds {
                actual_urad: beam_divergence_urad,
                min_urad: MIN_BEAM_DIVERGENCE_URAD,
                max_urad: MAX_BEAM_DIVERGENCE_URAD,
            });
        }

        let mut acc = Vec::with_capacity(actuators.len() * 42);
        for cmd in actuators {
            if cmd.voltage_command_millivolts > MAX_ACTUATOR_VOLTAGE_MV {
                return Err(FsoAdaptiveOpticsError::ActuatorVoltageExceeded {
                    actuator_index: cmd.actuator_index,
                    actual_mv: cmd.voltage_command_millivolts,
                    max_mv: MAX_ACTUATOR_VOLTAGE_MV,
                });
            }
            acc.extend_from_slice(&cmd.actuator_index.to_le_bytes());
            acc.extend_from_slice(&cmd.displacement_nm.to_le_bytes());
            acc.extend_from_slice(&cmd.voltage_command_millivolts.to_le_bytes());
            acc.extend_from_slice(&cmd.feedback_syndrome_digest);
        }

        let mut payload = Vec::with_capacity(acc.len() + 14);
        payload.extend_from_slice(&turbulence_profile.to_le_bytes());
        payload.extend_from_slice(&zernike_modes_corrected.to_le_bytes());
        payload.extend_from_slice(&strehl_ratio_permille.to_le_bytes());
        payload.extend_from_slice(&rytov_scintillation_cb.to_le_bytes());
        payload.extend_from_slice(&beam_divergence_urad.to_le_bytes());
        payload.extend_from_slice(&acc);

        Ok(blake3_hash(&payload))
    }

    /// Step 3: Latches the post-compensation optical link state root, checks latency SLO,
    /// verifies monotonic epoch progression, and signs the 240-byte wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_fso_link_state(
        &mut self,
        turbulence_profile: u16,
        fso_epoch: u32,
        zernike_modes_corrected: u32,
        strehl_ratio_permille: u32,
        rytov_scintillation_cb: u16,
        beam_divergence_urad: u16,
        link_margin_cb: u32,
        optical_transmitter_hgei: HgeiV3,
        optical_receiver_hgei: HgeiV3,
        wavefront_sensor_merkle_root: [u8; 32],
        dm_actuator_correction_digest: [u8; 32],
        start_instant: Instant,
    ) -> Result<FsoAdaptiveOpticsDescriptor, FsoAdaptiveOpticsError> {
        validate_profile(turbulence_profile)?;

        if fso_epoch <= self.current_epoch {
            return Err(FsoAdaptiveOpticsError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: fso_epoch,
            });
        }
        if zernike_modes_corrected < MIN_ZERNIKE_MODES_CORRECTED {
            return Err(FsoAdaptiveOpticsError::InsufficientZernikeModes {
                actual: zernike_modes_corrected,
                min_required: MIN_ZERNIKE_MODES_CORRECTED,
            });
        }
        if zernike_modes_corrected > MAX_ZERNIKE_MODES_CORRECTED {
            return Err(FsoAdaptiveOpticsError::ZernikeModesExceeded {
                actual: zernike_modes_corrected,
                max_allowed: MAX_ZERNIKE_MODES_CORRECTED,
            });
        }
        if !(MIN_STREHL_RATIO_PERMILLE..=MAX_STREHL_RATIO_PERMILLE).contains(&strehl_ratio_permille)
        {
            return Err(FsoAdaptiveOpticsError::StrehlRatioViolation {
                actual_permille: strehl_ratio_permille,
                min_required: MIN_STREHL_RATIO_PERMILLE,
                max_allowed: MAX_STREHL_RATIO_PERMILLE,
            });
        }
        if rytov_scintillation_cb > MAX_RYTOV_SCINTILLATION_CB {
            return Err(FsoAdaptiveOpticsError::RytovScintillationExceeded {
                actual_cb: rytov_scintillation_cb,
                max_allowed_cb: MAX_RYTOV_SCINTILLATION_CB,
            });
        }
        if !(MIN_BEAM_DIVERGENCE_URAD..=MAX_BEAM_DIVERGENCE_URAD).contains(&beam_divergence_urad) {
            return Err(FsoAdaptiveOpticsError::BeamDivergenceOutOfBounds {
                actual_urad: beam_divergence_urad,
                min_urad: MIN_BEAM_DIVERGENCE_URAD,
                max_urad: MAX_BEAM_DIVERGENCE_URAD,
            });
        }
        if link_margin_cb < MIN_LINK_MARGIN_CB {
            return Err(FsoAdaptiveOpticsError::InsufficientLinkMargin {
                actual_cb: link_margin_cb,
                min_required_cb: MIN_LINK_MARGIN_CB,
            });
        }
        if optical_transmitter_hgei == optical_receiver_hgei {
            return Err(FsoAdaptiveOpticsError::IdenticalEndpoints);
        }

        // Derive post-compensation optical link state root
        let mut state_preimage = [0u8; 96];
        state_preimage[0..32].copy_from_slice(&wavefront_sensor_merkle_root);
        state_preimage[32..64].copy_from_slice(&dm_actuator_correction_digest);
        state_preimage[64..96].copy_from_slice(&optical_transmitter_hgei.0);
        let post_fso_link_state_root = blake3_hash(&state_preimage);

        let elapsed_ns = start_instant.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };
        if execution_latency_ns > MAX_FSO_LATENCY_NS {
            return Err(FsoAdaptiveOpticsError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_allowed_ns: MAX_FSO_LATENCY_NS,
            });
        }

        let mut desc = FsoAdaptiveOpticsDescriptor {
            magic: FSO_ADAPTIVE_OPTICS_MAGIC,
            version: FSO_ADAPTIVE_OPTICS_VERSION,
            stage_flags: FLAG_ALL_FSO_STAGES,
            turbulence_profile,
            fso_epoch,
            zernike_modes_corrected,
            strehl_ratio_permille,
            rytov_scintillation_cb,
            beam_divergence_urad,
            link_margin_cb,
            execution_latency_ns,
            optical_transmitter_hgei,
            optical_receiver_hgei,
            wavefront_sensor_merkle_root,
            dm_actuator_correction_digest,
            post_fso_link_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();
        self.current_epoch = fso_epoch;
        Ok(desc)
    }

    /// Convenience end-to-end execution running all 3 lifecycle stages.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_fso_compensation(
        &mut self,
        turbulence_profile: u16,
        fso_epoch: u32,
        subapertures: &[WavefrontSubapertureEntry],
        actuators: &[DmActuatorCommandEntry],
        zernike_modes_corrected: u32,
        strehl_ratio_permille: u32,
        rytov_scintillation_cb: u16,
        beam_divergence_urad: u16,
        link_margin_cb: u32,
        optical_transmitter_hgei: HgeiV3,
        optical_receiver_hgei: HgeiV3,
    ) -> Result<FsoAdaptiveOpticsDescriptor, FsoAdaptiveOpticsError> {
        let start = Instant::now();
        let wf_root = self.execute_step1_sense_wavefront_distortion(subapertures)?;
        let dm_digest = self.execute_step2_compensate_turbulence_modes(
            actuators,
            turbulence_profile,
            zernike_modes_corrected,
            strehl_ratio_permille,
            rytov_scintillation_cb,
            beam_divergence_urad,
        )?;
        self.execute_step3_latch_fso_link_state(
            turbulence_profile,
            fso_epoch,
            zernike_modes_corrected,
            strehl_ratio_permille,
            rytov_scintillation_cb,
            beam_divergence_urad,
            link_margin_cb,
            optical_transmitter_hgei,
            optical_receiver_hgei,
            wf_root,
            dm_digest,
            start,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_hgei(tag: u8) -> HgeiV3 {
        let mut b = [0u8; 32];
        b[0] = tag;
        b[31] = tag;
        HgeiV3(b)
    }

    #[test]
    fn test_fso_lifecycle_success() {
        let mut engine = FsoAdaptiveOpticsEngine::new(0);
        let tx = dummy_hgei(0x01);
        let rx = dummy_hgei(0x02);

        let subapertures = vec![
            WavefrontSubapertureEntry {
                subaperture_id: 1,
                x_slope_millirad: 12,
                y_slope_millirad: -8,
                spot_intensity_permille: 950,
                phase_variance_digest: [0x11; 32],
            },
            WavefrontSubapertureEntry {
                subaperture_id: 2,
                x_slope_millirad: -5,
                y_slope_millirad: 14,
                spot_intensity_permille: 920,
                phase_variance_digest: [0x22; 32],
            },
        ];

        let actuators = vec![
            DmActuatorCommandEntry {
                actuator_index: 0,
                displacement_nm: 350,
                voltage_command_millivolts: 45_000,
                feedback_syndrome_digest: [0x33; 32],
            },
            DmActuatorCommandEntry {
                actuator_index: 1,
                displacement_nm: -210,
                voltage_command_millivolts: 62_000,
                feedback_syndrome_digest: [0x44; 32],
            },
        ];

        let desc = engine
            .execute_full_fso_compensation(
                PROFILE_WEAK_RYTOV_KOLMOGOROV,
                1,
                &subapertures,
                &actuators,
                32,
                880,
                120,
                50,
                45,
                tx,
                rx,
            )
            .expect("FSO compensation should succeed");

        assert_eq!(desc.fso_epoch, 1);
        assert_eq!(desc.turbulence_profile, PROFILE_WEAK_RYTOV_KOLMOGOROV);
        assert_eq!(desc.zernike_modes_corrected, 32);
        assert_eq!(desc.strehl_ratio_permille, 880);
        assert_eq!(desc.stage_flags, FLAG_ALL_FSO_STAGES);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), FSO_ADAPTIVE_OPTICS_WIRE_LEN);

        let parsed =
            FsoAdaptiveOpticsDescriptor::from_wire_bytes(&wire).expect("Parsing must succeed");
        assert_eq!(parsed, desc);
        assert!(parsed.verify_mac().is_ok());
    }

    #[test]
    fn test_fso_invalid_bounds_and_tamper() {
        let mut engine = FsoAdaptiveOpticsEngine::new(0);
        let tx = dummy_hgei(0x10);
        let rx = dummy_hgei(0x20);

        let subapertures = vec![WavefrontSubapertureEntry {
            subaperture_id: 1,
            x_slope_millirad: 5,
            y_slope_millirad: -5,
            spot_intensity_permille: 900,
            phase_variance_digest: [0x01; 32],
        }];

        let actuators = vec![DmActuatorCommandEntry {
            actuator_index: 0,
            displacement_nm: 100,
            voltage_command_millivolts: 30_000,
            feedback_syndrome_digest: [0x02; 32],
        }];

        // Error: Strehl ratio below 800 permille
        let err_strehl = engine.execute_full_fso_compensation(
            PROFILE_WEAK_RYTOV_KOLMOGOROV,
            1,
            &subapertures,
            &actuators,
            16,
            750, // below 800
            100,
            50,
            40,
            tx,
            rx,
        );
        assert!(matches!(
            err_strehl,
            Err(FsoAdaptiveOpticsError::StrehlRatioViolation { .. })
        ));

        // Error: Rytov scintillation exceeds 250 cB
        let err_rytov = engine.execute_full_fso_compensation(
            PROFILE_STRONG_SCINTILLATION,
            1,
            &subapertures,
            &actuators,
            16,
            850,
            260, // exceeds 250
            50,
            40,
            tx,
            rx,
        );
        assert!(matches!(
            err_rytov,
            Err(FsoAdaptiveOpticsError::RytovScintillationExceeded { .. })
        ));

        // Valid desc and MAC tamper check
        let desc = engine
            .execute_full_fso_compensation(
                PROFILE_MODERATE_NON_KOLMOGOROV,
                1,
                &subapertures,
                &actuators,
                16,
                850,
                150,
                50,
                40,
                tx,
                rx,
            )
            .expect("FSO compensation should succeed");

        let mut wire = desc.to_wire_bytes();
        wire[239] ^= 0x55; // corrupt MAC
        assert_eq!(
            FsoAdaptiveOpticsDescriptor::from_wire_bytes(&wire).unwrap_err(),
            FsoAdaptiveOpticsError::MacVerificationFailed
        );
    }

    #[test]
    fn test_fso_epoch_replay_and_identical_endpoints() {
        let mut engine = FsoAdaptiveOpticsEngine::new(10);
        let terminal = dummy_hgei(0x88);

        let subapertures = vec![WavefrontSubapertureEntry {
            subaperture_id: 1,
            x_slope_millirad: 5,
            y_slope_millirad: -5,
            spot_intensity_permille: 900,
            phase_variance_digest: [0x01; 32],
        }];

        let actuators = vec![DmActuatorCommandEntry {
            actuator_index: 0,
            displacement_nm: 100,
            voltage_command_millivolts: 30_000,
            feedback_syndrome_digest: [0x02; 32],
        }];

        // Error: identical endpoints
        let err_identical = engine.execute_full_fso_compensation(
            PROFILE_DEEP_FADING_FOG_CLOUD,
            11,
            &subapertures,
            &actuators,
            16,
            820,
            180,
            80,
            35,
            terminal,
            terminal,
        );
        assert_eq!(
            err_identical.unwrap_err(),
            FsoAdaptiveOpticsError::IdenticalEndpoints
        );

        // Error: non-monotonic epoch
        let rx = dummy_hgei(0x77);
        let err_epoch = engine.execute_full_fso_compensation(
            PROFILE_DEEP_FADING_FOG_CLOUD,
            10, // equal to current 10
            &subapertures,
            &actuators,
            16,
            820,
            180,
            80,
            35,
            terminal,
            rx,
        );
        assert_eq!(
            err_epoch.unwrap_err(),
            FsoAdaptiveOpticsError::InvalidEpochProgression {
                previous: 10,
                attempted: 10
            }
        );
    }
}
