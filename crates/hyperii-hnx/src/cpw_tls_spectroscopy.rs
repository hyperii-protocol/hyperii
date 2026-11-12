#![forbid(unsafe_code)]
//! # Stage 156: Micro-Kelvin Superconducting Coplanar Waveguide (CPW) Resonator Dielectric Loss Tangent & Two-Level System (TLS) Spectroscopy Mesh Engine
//!
//! Master Specification Chapter 4, 136, Table 12.18 (`CONF-138`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements verifiable characterization, microwave calibration, dielectric loss tangent evaluation, and
//! individual two-level system (TLS) spectroscopy for micro-Kelvin superconducting coplanar waveguide (CPW)
//! resonators. Provides high-fidelity quantum state buses, kinetic inductance detector (KID) interfaces,
//! and circuit quantum electrodynamics (cQED) interconnects. Enforces resonance frequencies
//! ($1{,}000..=12{,}000\text{ MHz}$), evaluated segment channels ($16..=4{,}096$), internal quality factors
//! $Q_i$ ($50..=50{,}000\text{ thousands}$ = $5 \times 10^4..=5 \times 10^7$), TLS loss tangents
//! $\tan\delta_{\text{TLS}}$ ($1..=5{,}000\times 10^{-7}$), circulating photon numbers
//! ($10..=100{,}000\text{ centi-photons}$ = $0.1..=1{,}000\text{ photons}$), mixing chamber temperatures
//! ($5..=500\text{ mK}$), TLS electric saturation fields ($1..=1{,}000\text{ V/m}$), strictly monotonic epoch
//! progression, and canonical 240-byte wire descriptors (`HCPW`) authenticated under domain
//! `HYPERII-V3-SUPERCONDUCTING-CPW-TLS-MESH-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 156 Superconducting CPW TLS Spectroscopy Engine.
pub const DOMAIN_SUPERCONDUCTING_CPW_TLS_STR: &str = "HYPERII-V3-SUPERCONDUCTING-CPW-TLS-MESH-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_SUPERCONDUCTING_CPW_TLS: &[u8] = b"HYPERII-V3-SUPERCONDUCTING-CPW-TLS-MESH-V1";

/// 4-byte wire magic `HCPW` (`[0x48, 0x43, 0x50, 0x57]`).
pub const SUPERCONDUCTING_CPW_TLS_MAGIC: [u8; 4] = [0x48, 0x43, 0x50, 0x57];

/// Canonical wire length for `CpwTlsSpectroscopyDescriptor` (240 bytes).
pub const SUPERCONDUCTING_CPW_TLS_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const SUPERCONDUCTING_CPW_TLS_VERSION: u8 = 1;

/// Stage flag bit 0: CPW geometry and microwave resonance calibrated.
pub const FLAG_CPW_GEOMETRY_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Dielectric loss tangent and TLS spectroscopy measured.
pub const FLAG_TLS_SPECTROSCOPY_MEASURED: u8 = 0x02;
/// Stage flag bit 2: Superconducting CPW mesh state latched and epoch progression verified.
pub const FLAG_CPW_MESH_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Superconducting CPW wire descriptor sealed.
pub const FLAG_CPW_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_CPW_STAGES: u8 = FLAG_CPW_GEOMETRY_CALIBRATED
    | FLAG_TLS_SPECTROSCOPY_MEASURED
    | FLAG_CPW_MESH_STATE_LATCHED
    | FLAG_CPW_DESCRIPTOR_SEALED;

/// Profile 1: Niobium on Sapphire Coplanar Waveguide Resonator (High-Q Quantum Bus).
pub const PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q: u16 = 1;
/// Profile 2: Aluminum on High-Resistivity Silicon Resonator (TLS Saturation Characterization).
pub const PROFILE_ALUMINUM_ON_SILICON_TLS_SATURATION: u16 = 2;
/// Profile 3: Titanium Nitride (TiN) Kinetic Inductance Detector Resonator (Ultra-low loss).
pub const PROFILE_TITANIUM_NITRIDE_KID_LOW_LOSS: u16 = 3;
/// Profile 4: Tantalum on Sapphire Extended Coherence Interconnect (cQED Bus).
pub const PROFILE_TANTALUM_ON_SAPPHIRE_COHERENCE_BUS: u16 = 4;

/// Minimum allowable evaluated CPW segments (`16` segments).
pub const MIN_CPW_SEGMENTS: u32 = 16;
/// Maximum allowable evaluated CPW segments (`4,096` segments).
pub const MAX_CPW_SEGMENTS: u32 = 4_096;

/// Minimum resonance frequency in megahertz (`1,000 MHz` = `1.0 GHz`).
pub const MIN_RESONANCE_FREQ_MHZ: u32 = 1_000;
/// Maximum resonance frequency in megahertz (`12,000 MHz` = `12.0 GHz`).
pub const MAX_RESONANCE_FREQ_MHZ: u32 = 12_000;

/// Minimum internal quality factor $Q_i$ in thousands (`50` = `50,000`).
pub const MIN_INTERNAL_Q_THOUSANDS: u32 = 50;
/// Maximum internal quality factor $Q_i$ in thousands (`50,000` = `50,000,000`).
pub const MAX_INTERNAL_Q_THOUSANDS: u32 = 50_000;

/// Minimum TLS loss tangent $\tan\delta_{\text{TLS}}$ scaled by $10^7$ (`1` = $1.0 \times 10^{-7}$).
pub const MIN_TLS_LOSS_TANGENT_SCALED: u32 = 1;
/// Maximum TLS loss tangent $\tan\delta_{\text{TLS}}$ scaled by $10^7$ (`5,000` = $5.0 \times 10^{-4}$).
pub const MAX_TLS_LOSS_TANGENT_SCALED: u32 = 5_000;

/// Minimum circulating photon power in centi-photons (`10` = `0.1 photon`).
pub const MIN_CIRCULATING_CENTI_PHOTONS: u32 = 10;
/// Maximum circulating photon power in centi-photons (`100,000` = `1,000 photons`).
pub const MAX_CIRCULATING_CENTI_PHOTONS: u32 = 100_000;

/// Minimum mixing chamber temperature in millikelvin (`5 mK`).
pub const MIN_MIXING_CHAMBER_TEMP_MK: u32 = 5;
/// Maximum mixing chamber temperature in millikelvin (`500 mK`).
pub const MAX_MIXING_CHAMBER_TEMP_MK: u32 = 500;

/// Minimum TLS electric saturation field in V/m (`1 V/m`).
pub const MIN_SATURATION_FIELD_V_PER_M: u32 = 1;
/// Maximum TLS electric saturation field in V/m (`1,000 V/m`).
pub const MAX_SATURATION_FIELD_V_PER_M: u32 = 1_000;

/// Maximum execution latency SLO for CPW TLS spectroscopy lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_CPW_LATENCY_NS: u64 = 10_000_000;

/// Calibration record for an individual CPW waveguide segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpwSegmentCalibrationEntry {
    /// Zero-based CPW segment index ($0..=4{,}095$).
    pub segment_index: u32,
    /// Characteristic impedance in ohms ($40..=60\text{ }\Omega$).
    pub characteristic_impedance_ohms: u16,
    /// Center conductor trace width in micrometers ($5..=50\text{ }\mu\text{m}$).
    pub center_trace_width_um: u16,
    /// Ground-to-trace gap width in micrometers ($2..=30\text{ }\mu\text{m}$).
    pub gap_width_um: u16,
    /// Kinetic inductance fraction $\alpha_k$ in permille ($10..=900\text{ \textperthousand}$).
    pub kinetic_inductance_fraction_permille: u16,
    /// Measured resonance frequency in megahertz ($1{,}000..=12{,}000\text{ MHz}$).
    pub resonance_freq_mhz: u32,
    /// Measured internal quality factor $Q_i$ in thousands ($50..=50{,}000$).
    pub internal_q_thousands: u32,
    /// Segment-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from two-level system (TLS) power/temperature sweep spectroscopy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSpectroscopyTelemetryEntry {
    /// Zero-based telemetry sweep sample index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Average circulating intra-cavity photon number in centi-photons ($10..=100{,}000$).
    pub circulating_centi_photons: u32,
    /// Measured TLS loss tangent scaled by $10^7$ ($1..=5{,}000$).
    pub loss_tangent_scaled: u32,
    /// Cryogenic mixing chamber temperature in millikelvin ($5..=500\text{ mK}$).
    pub mixing_chamber_temp_mk: u32,
    /// Electric saturation field $E_c$ in V/m ($1..=1{,}000\text{ V/m}$).
    pub saturation_field_v_per_m: u32,
    /// TLS-induced fractional frequency shift $\delta f / f_0$ in kHz ($-500..=500\text{ kHz}$).
    pub frequency_shift_khz: i32,
    /// Phase noise PSD at 10 kHz offset in dBc/Hz ($-140..=-60\text{ dBc/Hz}$).
    pub phase_noise_dbc_per_hz: i16,
    /// Microwave readout signal-to-noise ratio in centibels ($100..=800\text{ cB}$).
    pub readout_snr_cb: u16,
}

/// Canonical 240-byte wire descriptor for Stage 156 CPW TLS Spectroscopy Mesh Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CpwTlsSpectroscopyDescriptor {
    /// Magic identifier bytes (`HCPW` = `[0x48, 0x43, 0x50, 0x57]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Superconducting CPW resonator profile (`PROFILE_*`, 1..=4).
    pub cpw_profile: u16,
    /// Strictly monotonic CPW spectroscopy epoch counter ($E_{i+1} > E_i$).
    pub cpw_epoch: u32,
    /// Total evaluated CPW segments ($16..=4{,}096$).
    pub segment_count: u32,
    /// Resonance frequency in megahertz ($1{,}000..=12{,}000\text{ MHz}$).
    pub resonance_freq_mhz: u32,
    /// Internal quality factor $Q_i$ in thousands ($50..=50{,}000$).
    pub internal_q_thousands: u32,
    /// TLS loss tangent scaled by $10^7$ ($1..=5{,}000$).
    pub loss_tangent_scaled: u32,
    /// Average circulating intra-cavity photons in centi-photons ($10..=100{,}000$).
    pub circulating_centi_photons: u32,
    /// Mixing chamber temperature in millikelvin ($5..=500\text{ mK}$).
    pub mixing_chamber_temp_mk: u32,
    /// TLS electric saturation field in V/m ($1..=1{,}000\text{ V/m}$).
    pub saturation_field_v_per_m: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the master CPW resonator node.
    pub resonator_master_node_hgei: [u8; 32],
    /// HGEI identity of the destination quantum bus target node.
    pub quantum_bus_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all CPW segment calibration records.
    pub cpw_segments_merkle_root: [u8; 32],
    /// Digest over all TLS spectroscopy telemetry sweep entries.
    pub tls_spectroscopy_digest: [u8; 32],
    /// Latched post-spectroscopy state root binding previous epoch and current telemetry.
    pub latched_post_spectroscopy_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for CpwTlsSpectroscopyDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CpwTlsSpectroscopyDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("cpw_profile", &self.cpw_profile)
            .field("cpw_epoch", &self.cpw_epoch)
            .field("segment_count", &self.segment_count)
            .field("resonance_freq_mhz", &self.resonance_freq_mhz)
            .field("internal_q_thousands", &self.internal_q_thousands)
            .field("loss_tangent_scaled", &self.loss_tangent_scaled)
            .field("circulating_centi_photons", &self.circulating_centi_photons)
            .field("mixing_chamber_temp_mk", &self.mixing_chamber_temp_mk)
            .field("saturation_field_v_per_m", &self.saturation_field_v_per_m)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "resonator_master_node_hgei",
                &format_args!("{:02x?}...", &self.resonator_master_node_hgei[..8]),
            )
            .field(
                "quantum_bus_target_node_hgei",
                &format_args!("{:02x?}...", &self.quantum_bus_target_node_hgei[..8]),
            )
            .field(
                "cpw_segments_merkle_root",
                &format_args!("{:02x?}...", &self.cpw_segments_merkle_root[..8]),
            )
            .field(
                "tls_spectroscopy_digest",
                &format_args!("{:02x?}...", &self.tls_spectroscopy_digest[..8]),
            )
            .field(
                "latched_post_spectroscopy_state_root",
                &format_args!(
                    "{:02x?}...",
                    &self.latched_post_spectroscopy_state_root[..8]
                ),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 156 CPW TLS Spectroscopy operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpwTlsSpectroscopyError {
    /// Wire magic bytes did not match `HCPW`.
    InvalidMagic([u8; 4]),
    /// Wire payload length was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Protocol version is unsupported.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle stage flags bitmask.
    IncompleteStages(u8),
    /// Unrecognized CPW resonator profile ID.
    UnknownProfile(u16),
    /// CPW segment count was outside permissible bounds.
    InvalidSegmentCount { count: u32, min: u32, max: u32 },
    /// Resonance frequency outside allowable limits.
    InvalidResonanceFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Internal quality factor outside allowable bounds.
    InvalidInternalQ {
        q_thousands: u32,
        min: u32,
        max: u32,
    },
    /// TLS loss tangent outside permissible bounds.
    InvalidLossTangent { scaled: u32, min: u32, max: u32 },
    /// Circulating photon power outside permissible bounds.
    InvalidCirculatingPhotons {
        centi_photons: u32,
        min: u32,
        max: u32,
    },
    /// Mixing chamber temperature outside permissible bounds.
    InvalidMixingChamberTemp { temp_mk: u32, min: u32, max: u32 },
    /// TLS electric saturation field outside permissible bounds.
    InvalidSaturationField {
        field_v_per_m: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Resonator master and quantum bus target nodes share the same HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms SLO budget.
    LatencyBudgetExceeded { latency_ns: u64, max_ns: u64 },
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Empty calibration entries slice provided.
    EmptyCalibrationEntries,
    /// Empty telemetry sweep entries slice provided.
    EmptyTelemetryEntries,
}

impl fmt::Display for CpwTlsSpectroscopyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid CPW magic: {:02X?}", m),
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} (expected 240)", len)
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {}", v),
            Self::IncompleteStages(flags) => {
                write!(f, "Incomplete stage flags bitmask: 0x{:02X}", flags)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown CPW profile: {}", p),
            Self::InvalidSegmentCount { count, min, max } => {
                write!(
                    f,
                    "Invalid segment count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidResonanceFrequency { freq_mhz, min, max } => write!(
                f,
                "Invalid resonance frequency: {} MHz (valid: {}..={})",
                freq_mhz, min, max
            ),
            Self::InvalidInternalQ {
                q_thousands,
                min,
                max,
            } => write!(
                f,
                "Invalid internal Q: {} thousands (valid: {}..={})",
                q_thousands, min, max
            ),
            Self::InvalidLossTangent { scaled, min, max } => write!(
                f,
                "Invalid TLS loss tangent: {} x10^-7 (valid: {}..={})",
                scaled, min, max
            ),
            Self::InvalidCirculatingPhotons {
                centi_photons,
                min,
                max,
            } => write!(
                f,
                "Invalid circulating photons: {} cPhotons (valid: {}..={})",
                centi_photons, min, max
            ),
            Self::InvalidMixingChamberTemp { temp_mk, min, max } => write!(
                f,
                "Invalid mixing chamber temp: {} mK (valid: {}..={})",
                temp_mk, min, max
            ),
            Self::InvalidSaturationField {
                field_v_per_m,
                min,
                max,
            } => write!(
                f,
                "Invalid saturation field: {} V/m (valid: {}..={})",
                field_v_per_m, min, max
            ),
            Self::NonMonotonicEpoch { previous, offered } => write!(
                f,
                "Non-monotonic epoch progression: previous={}, offered={}",
                previous, offered
            ),
            Self::EndpointCollision(hgei) => {
                write!(
                    f,
                    "Endpoint collision between resonator and target: {:02X?}",
                    hgei
                )
            }
            Self::LatencyBudgetExceeded { latency_ns, max_ns } => write!(
                f,
                "Latency budget exceeded: {} ns (max: {} ns)",
                latency_ns, max_ns
            ),
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::EmptyCalibrationEntries => write!(f, "Empty calibration entries slice provided"),
            Self::EmptyTelemetryEntries => write!(f, "Empty telemetry entries slice provided"),
        }
    }
}

impl std::error::Error for CpwTlsSpectroscopyError {}

impl CpwTlsSpectroscopyDescriptor {
    /// Serializes the descriptor into a canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; SUPERCONDUCTING_CPW_TLS_WIRE_LEN] {
        let mut buf = [0u8; SUPERCONDUCTING_CPW_TLS_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.cpw_profile.to_le_bytes());
        buf[8..12].copy_from_slice(&self.cpw_epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.segment_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.resonance_freq_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.internal_q_thousands.to_le_bytes());
        buf[24..28].copy_from_slice(&self.loss_tangent_scaled.to_le_bytes());
        buf[28..32].copy_from_slice(&self.circulating_centi_photons.to_le_bytes());
        buf[32..36].copy_from_slice(&self.mixing_chamber_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.saturation_field_v_per_m.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.resonator_master_node_hgei);
        buf[80..112].copy_from_slice(&self.quantum_bus_target_node_hgei);
        buf[112..144].copy_from_slice(&self.cpw_segments_merkle_root);
        buf[144..176].copy_from_slice(&self.tls_spectroscopy_digest);
        buf[176..208].copy_from_slice(&self.latched_post_spectroscopy_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire slice using the provided derived MAC key.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, CpwTlsSpectroscopyError> {
        if bytes.len() != SUPERCONDUCTING_CPW_TLS_WIRE_LEN {
            return Err(CpwTlsSpectroscopyError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SUPERCONDUCTING_CPW_TLS_MAGIC {
            return Err(CpwTlsSpectroscopyError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SUPERCONDUCTING_CPW_TLS_VERSION {
            return Err(CpwTlsSpectroscopyError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_CPW_STAGES {
            return Err(CpwTlsSpectroscopyError::IncompleteStages(flags));
        }

        let profile = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q..=PROFILE_TANTALUM_ON_SAPPHIRE_COHERENCE_BUS)
            .contains(&profile)
        {
            return Err(CpwTlsSpectroscopyError::UnknownProfile(profile));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let segments = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_CPW_SEGMENTS..=MAX_CPW_SEGMENTS).contains(&segments) {
            return Err(CpwTlsSpectroscopyError::InvalidSegmentCount {
                count: segments,
                min: MIN_CPW_SEGMENTS,
                max: MAX_CPW_SEGMENTS,
            });
        }

        let freq_mhz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_RESONANCE_FREQ_MHZ..=MAX_RESONANCE_FREQ_MHZ).contains(&freq_mhz) {
            return Err(CpwTlsSpectroscopyError::InvalidResonanceFrequency {
                freq_mhz,
                min: MIN_RESONANCE_FREQ_MHZ,
                max: MAX_RESONANCE_FREQ_MHZ,
            });
        }

        let q_thousands = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_INTERNAL_Q_THOUSANDS..=MAX_INTERNAL_Q_THOUSANDS).contains(&q_thousands) {
            return Err(CpwTlsSpectroscopyError::InvalidInternalQ {
                q_thousands,
                min: MIN_INTERNAL_Q_THOUSANDS,
                max: MAX_INTERNAL_Q_THOUSANDS,
            });
        }

        let loss_scaled = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_TLS_LOSS_TANGENT_SCALED..=MAX_TLS_LOSS_TANGENT_SCALED).contains(&loss_scaled) {
            return Err(CpwTlsSpectroscopyError::InvalidLossTangent {
                scaled: loss_scaled,
                min: MIN_TLS_LOSS_TANGENT_SCALED,
                max: MAX_TLS_LOSS_TANGENT_SCALED,
            });
        }

        let photons = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_CIRCULATING_CENTI_PHOTONS..=MAX_CIRCULATING_CENTI_PHOTONS).contains(&photons) {
            return Err(CpwTlsSpectroscopyError::InvalidCirculatingPhotons {
                centi_photons: photons,
                min: MIN_CIRCULATING_CENTI_PHOTONS,
                max: MAX_CIRCULATING_CENTI_PHOTONS,
            });
        }

        let temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_MIXING_CHAMBER_TEMP_MK..=MAX_MIXING_CHAMBER_TEMP_MK).contains(&temp_mk) {
            return Err(CpwTlsSpectroscopyError::InvalidMixingChamberTemp {
                temp_mk,
                min: MIN_MIXING_CHAMBER_TEMP_MK,
                max: MAX_MIXING_CHAMBER_TEMP_MK,
            });
        }

        let field = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SATURATION_FIELD_V_PER_M..=MAX_SATURATION_FIELD_V_PER_M).contains(&field) {
            return Err(CpwTlsSpectroscopyError::InvalidSaturationField {
                field_v_per_m: field,
                min: MIN_SATURATION_FIELD_V_PER_M,
                max: MAX_SATURATION_FIELD_V_PER_M,
            });
        }

        let latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if latency_ns > MAX_CPW_LATENCY_NS {
            return Err(CpwTlsSpectroscopyError::LatencyBudgetExceeded {
                latency_ns,
                max_ns: MAX_CPW_LATENCY_NS,
            });
        }

        let mut resonator_node = [0u8; 32];
        resonator_node.copy_from_slice(&bytes[48..80]);

        let mut target_node = [0u8; 32];
        target_node.copy_from_slice(&bytes[80..112]);

        if resonator_node == target_node {
            return Err(CpwTlsSpectroscopyError::EndpointCollision(resonator_node));
        }

        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut state_root = [0u8; 32];
        state_root.copy_from_slice(&bytes[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(CpwTlsSpectroscopyError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            cpw_profile: profile,
            cpw_epoch: epoch,
            segment_count: segments,
            resonance_freq_mhz: freq_mhz,
            internal_q_thousands: q_thousands,
            loss_tangent_scaled: loss_scaled,
            circulating_centi_photons: photons,
            mixing_chamber_temp_mk: temp_mk,
            saturation_field_v_per_m: field,
            execution_latency_ns: latency_ns,
            resonator_master_node_hgei: resonator_node,
            quantum_bus_target_node_hgei: target_node,
            cpw_segments_merkle_root: merkle_root,
            tls_spectroscopy_digest: telemetry_digest,
            latched_post_spectroscopy_state_root: state_root,
            mac,
        })
    }
}

/// Stage 156 Superconducting CPW TLS Spectroscopy Engine coordinator.
pub struct CpwTlsSpectroscopyEngine {
    mac_key: [u8; 32],
}

impl CpwTlsSpectroscopyEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_SUPERCONDUCTING_CPW_TLS_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate CPW geometry, impedance matching, and microwave resonance across segments.
    pub fn execute_step1_calibrate_cpw_geometry_and_resonator(
        &self,
        profile: u16,
        calibrations: &[CpwSegmentCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32), CpwTlsSpectroscopyError> {
        if calibrations.is_empty() {
            return Err(CpwTlsSpectroscopyError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_CPW_SEGMENTS..=MAX_CPW_SEGMENTS).contains(&count) {
            return Err(CpwTlsSpectroscopyError::InvalidSegmentCount {
                count,
                min: MIN_CPW_SEGMENTS,
                max: MAX_CPW_SEGMENTS,
            });
        }

        if !(PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q..=PROFILE_TANTALUM_ON_SAPPHIRE_COHERENCE_BUS)
            .contains(&profile)
        {
            return Err(CpwTlsSpectroscopyError::UnknownProfile(profile));
        }

        let mut sum_freq: u64 = 0;
        let mut sum_q: u64 = 0;

        for entry in calibrations {
            if !(MIN_RESONANCE_FREQ_MHZ..=MAX_RESONANCE_FREQ_MHZ)
                .contains(&entry.resonance_freq_mhz)
            {
                return Err(CpwTlsSpectroscopyError::InvalidResonanceFrequency {
                    freq_mhz: entry.resonance_freq_mhz,
                    min: MIN_RESONANCE_FREQ_MHZ,
                    max: MAX_RESONANCE_FREQ_MHZ,
                });
            }

            if !(MIN_INTERNAL_Q_THOUSANDS..=MAX_INTERNAL_Q_THOUSANDS)
                .contains(&entry.internal_q_thousands)
            {
                return Err(CpwTlsSpectroscopyError::InvalidInternalQ {
                    q_thousands: entry.internal_q_thousands,
                    min: MIN_INTERNAL_Q_THOUSANDS,
                    max: MAX_INTERNAL_Q_THOUSANDS,
                });
            }

            sum_freq += entry.resonance_freq_mhz as u64;
            sum_q += entry.internal_q_thousands as u64;
        }

        let mean_freq = (sum_freq / count as u64) as u32;
        let mean_q = (sum_q / count as u64) as u32;

        let merkle_root = Self::compute_cpw_segments_merkle_root(calibrations);

        Ok((merkle_root, mean_freq, mean_q))
    }

    /// Step 2: Measure dielectric loss tangent and TLS saturation characteristics across power sweep.
    pub fn execute_step2_measure_tls_spectroscopy_and_loss_tangent(
        &self,
        readings: &[TlsSpectroscopyTelemetryEntry],
    ) -> Result<([u8; 32], u32, u32, u32, u32), CpwTlsSpectroscopyError> {
        if readings.is_empty() {
            return Err(CpwTlsSpectroscopyError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_loss: u64 = 0;
        let mut sum_photons: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_field: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 24);

        for r in readings {
            if !(MIN_TLS_LOSS_TANGENT_SCALED..=MAX_TLS_LOSS_TANGENT_SCALED)
                .contains(&r.loss_tangent_scaled)
            {
                return Err(CpwTlsSpectroscopyError::InvalidLossTangent {
                    scaled: r.loss_tangent_scaled,
                    min: MIN_TLS_LOSS_TANGENT_SCALED,
                    max: MAX_TLS_LOSS_TANGENT_SCALED,
                });
            }

            if !(MIN_CIRCULATING_CENTI_PHOTONS..=MAX_CIRCULATING_CENTI_PHOTONS)
                .contains(&r.circulating_centi_photons)
            {
                return Err(CpwTlsSpectroscopyError::InvalidCirculatingPhotons {
                    centi_photons: r.circulating_centi_photons,
                    min: MIN_CIRCULATING_CENTI_PHOTONS,
                    max: MAX_CIRCULATING_CENTI_PHOTONS,
                });
            }

            if !(MIN_MIXING_CHAMBER_TEMP_MK..=MAX_MIXING_CHAMBER_TEMP_MK)
                .contains(&r.mixing_chamber_temp_mk)
            {
                return Err(CpwTlsSpectroscopyError::InvalidMixingChamberTemp {
                    temp_mk: r.mixing_chamber_temp_mk,
                    min: MIN_MIXING_CHAMBER_TEMP_MK,
                    max: MAX_MIXING_CHAMBER_TEMP_MK,
                });
            }

            if !(MIN_SATURATION_FIELD_V_PER_M..=MAX_SATURATION_FIELD_V_PER_M)
                .contains(&r.saturation_field_v_per_m)
            {
                return Err(CpwTlsSpectroscopyError::InvalidSaturationField {
                    field_v_per_m: r.saturation_field_v_per_m,
                    min: MIN_SATURATION_FIELD_V_PER_M,
                    max: MAX_SATURATION_FIELD_V_PER_M,
                });
            }

            sum_loss += r.loss_tangent_scaled as u64;
            sum_photons += r.circulating_centi_photons as u64;
            sum_temp += r.mixing_chamber_temp_mk as u64;
            sum_field += r.saturation_field_v_per_m as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.circulating_centi_photons.to_le_bytes());
            hasher_payload.extend_from_slice(&r.loss_tangent_scaled.to_le_bytes());
            hasher_payload.extend_from_slice(&r.mixing_chamber_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.saturation_field_v_per_m.to_le_bytes());
            hasher_payload.extend_from_slice(&r.frequency_shift_khz.to_le_bytes());
            hasher_payload.extend_from_slice(&r.phase_noise_dbc_per_hz.to_le_bytes());
            hasher_payload.extend_from_slice(&r.readout_snr_cb.to_le_bytes());
        }

        let mean_loss = (sum_loss / count as u64) as u32;
        let mean_photons = (sum_photons / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_field = (sum_field / count as u64) as u32;
        let telemetry_digest = blake3_hash(&hasher_payload);

        Ok((
            telemetry_digest,
            mean_loss,
            mean_photons,
            mean_temp,
            mean_field,
        ))
    }

    /// Step 3: Verify monotonic epoch progression, compute latched state root, and seal 240B descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_cpw_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        mean_freq: u32,
        mean_q: u32,
        mean_loss: u32,
        mean_photons: u32,
        mean_temp: u32,
        mean_field: u32,
        segment_count: u32,
        resonator_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        start_time: Instant,
    ) -> Result<CpwTlsSpectroscopyDescriptor, CpwTlsSpectroscopyError> {
        if new_epoch <= previous_epoch {
            return Err(CpwTlsSpectroscopyError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: new_epoch,
            });
        }

        if resonator_hgei.0 == target_hgei.0 {
            return Err(CpwTlsSpectroscopyError::EndpointCollision(resonator_hgei.0));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_CPW_LATENCY_NS {
            return Err(CpwTlsSpectroscopyError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
                max_ns: MAX_CPW_LATENCY_NS,
            });
        }

        let mut state_hasher_input = [0u8; 128];
        state_hasher_input[0..32].copy_from_slice(previous_state_root);
        state_hasher_input[32..64].copy_from_slice(merkle_root);
        state_hasher_input[64..96].copy_from_slice(telemetry_digest);
        state_hasher_input[96..100].copy_from_slice(&new_epoch.to_le_bytes());
        state_hasher_input[100..102].copy_from_slice(&profile.to_le_bytes());
        state_hasher_input[102..106].copy_from_slice(&mean_freq.to_le_bytes());
        state_hasher_input[106..110].copy_from_slice(&mean_q.to_le_bytes());
        state_hasher_input[110..114].copy_from_slice(&mean_loss.to_le_bytes());
        state_hasher_input[114..128].copy_from_slice(&DOMAIN_SUPERCONDUCTING_CPW_TLS[0..14]);

        let latched_state_root = blake3_hash(&state_hasher_input);

        let mut desc = CpwTlsSpectroscopyDescriptor {
            magic: SUPERCONDUCTING_CPW_TLS_MAGIC,
            version: SUPERCONDUCTING_CPW_TLS_VERSION,
            flags: FLAG_ALL_CPW_STAGES,
            cpw_profile: profile,
            cpw_epoch: new_epoch,
            segment_count,
            resonance_freq_mhz: mean_freq,
            internal_q_thousands: mean_q,
            loss_tangent_scaled: mean_loss,
            circulating_centi_photons: mean_photons,
            mixing_chamber_temp_mk: mean_temp,
            saturation_field_v_per_m: mean_field,
            execution_latency_ns: elapsed_ns,
            resonator_master_node_hgei: resonator_hgei.0,
            quantum_bus_target_node_hgei: target_hgei.0,
            cpw_segments_merkle_root: *merkle_root,
            tls_spectroscopy_digest: *telemetry_digest,
            latched_post_spectroscopy_state_root: latched_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step CPW TLS spectroscopy execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_cpw_spectroscopy_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        calibrations: &[CpwSegmentCalibrationEntry],
        readings: &[TlsSpectroscopyTelemetryEntry],
        resonator_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<CpwTlsSpectroscopyDescriptor, CpwTlsSpectroscopyError> {
        let start = Instant::now();
        let (merkle_root, freq, q) =
            self.execute_step1_calibrate_cpw_geometry_and_resonator(profile, calibrations)?;
        let (telemetry_digest, loss, photons, temp, field) =
            self.execute_step2_measure_tls_spectroscopy_and_loss_tangent(readings)?;
        self.execute_step3_verify_cpw_mesh_state_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            freq,
            q,
            loss,
            photons,
            temp,
            field,
            calibrations.len() as u32,
            resonator_hgei,
            target_hgei,
            &merkle_root,
            &telemetry_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over CPW segment calibration entries.
    pub fn compute_cpw_segments_merkle_root(entries: &[CpwSegmentCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf = [0u8; 48];
                leaf[0..4].copy_from_slice(&e.segment_index.to_le_bytes());
                leaf[4..6].copy_from_slice(&e.characteristic_impedance_ohms.to_le_bytes());
                leaf[6..8].copy_from_slice(&e.center_trace_width_um.to_le_bytes());
                leaf[8..10].copy_from_slice(&e.gap_width_um.to_le_bytes());
                leaf[10..12].copy_from_slice(&e.kinetic_inductance_fraction_permille.to_le_bytes());
                leaf[12..16].copy_from_slice(&e.resonance_freq_mhz.to_le_bytes());
                leaf[16..48].copy_from_slice(&e.calibration_digest);
                blake3_hash(&leaf)
            })
            .collect();

        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next.push(blake3_hash(&combined));
                } else {
                    next.push(chunk[0]);
                }
            }
            layer = next;
        }

        layer[0]
    }
}

/// Helper constructor to manufacture distinct test nodes for Stage 156.
pub fn make_test_cpw_node(tag: u8) -> HgeiV3 {
    let mut hgei = [tag; 32];
    hgei[0] = 0x43; // 'C'
    hgei[1] = 0x50; // 'P'
    hgei[2] = 0x57; // 'W'
    HgeiV3(hgei)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<CpwSegmentCalibrationEntry> {
        (0..count)
            .map(|i| CpwSegmentCalibrationEntry {
                segment_index: i as u32,
                characteristic_impedance_ohms: 50,
                center_trace_width_um: 10 + ((i as u16 % 10) * 2),
                gap_width_um: 6 + (i as u16 % 5),
                kinetic_inductance_fraction_permille: 50 + ((i as u16 % 10) * 10),
                resonance_freq_mhz: 5_000 + ((i as u32 % 20) * 100),
                internal_q_thousands: 1_200 + ((i as u32 % 15) * 50),
                calibration_digest: blake3_hash(format!("cpw-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_telemetry(count: usize) -> Vec<TlsSpectroscopyTelemetryEntry> {
        (0..count)
            .map(|i| TlsSpectroscopyTelemetryEntry {
                sample_index: i as u32,
                circulating_centi_photons: 100 + ((i as u32 % 20) * 50),
                loss_tangent_scaled: 50 + ((i as u32 % 10) * 5),
                mixing_chamber_temp_mk: 15 + (i as u32 % 10),
                saturation_field_v_per_m: 25 + (i as u32 % 10),
                frequency_shift_khz: -20 + (i as i32 % 40),
                phase_noise_dbc_per_hz: -110 + (i as i16 % 20),
                readout_snr_cb: 350 + (i as u16 % 50),
            })
            .collect()
    }

    #[test]
    fn test_stage156_cpw_lifecycle_and_wire_roundtrip() {
        let master = make_test_cpw_node(0x10);
        let target = make_test_cpw_node(0x20);
        let seed = [0x5Au8; 32];
        let engine = CpwTlsSpectroscopyEngine::new(&seed);

        let calibrations = generate_test_calibrations(20);
        let telemetry = generate_test_telemetry(20);
        let prev_root = [0xAAu8; 32];

        let desc = engine
            .execute_full_cpw_spectroscopy_lifecycle(
                0,
                1,
                PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
                &calibrations,
                &telemetry,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, SUPERCONDUCTING_CPW_TLS_MAGIC);
        assert_eq!(desc.version, SUPERCONDUCTING_CPW_TLS_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_CPW_STAGES);
        assert_eq!(desc.cpw_profile, PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q);
        assert_eq!(desc.cpw_epoch, 1);
        assert_eq!(desc.segment_count, 20);
        assert!(desc.resonance_freq_mhz >= MIN_RESONANCE_FREQ_MHZ);
        assert!(desc.resonance_freq_mhz <= MAX_RESONANCE_FREQ_MHZ);
        assert!(desc.internal_q_thousands >= MIN_INTERNAL_Q_THOUSANDS);
        assert!(desc.internal_q_thousands <= MAX_INTERNAL_Q_THOUSANDS);
        assert!(desc.loss_tangent_scaled >= MIN_TLS_LOSS_TANGENT_SCALED);
        assert!(desc.loss_tangent_scaled <= MAX_TLS_LOSS_TANGENT_SCALED);
        assert!(desc.circulating_centi_photons >= MIN_CIRCULATING_CENTI_PHOTONS);
        assert!(desc.circulating_centi_photons <= MAX_CIRCULATING_CENTI_PHOTONS);
        assert!(desc.mixing_chamber_temp_mk >= MIN_MIXING_CHAMBER_TEMP_MK);
        assert!(desc.mixing_chamber_temp_mk <= MAX_MIXING_CHAMBER_TEMP_MK);
        assert!(desc.saturation_field_v_per_m >= MIN_SATURATION_FIELD_V_PER_M);
        assert!(desc.saturation_field_v_per_m <= MAX_SATURATION_FIELD_V_PER_M);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), SUPERCONDUCTING_CPW_TLS_WIRE_LEN);

        let parsed = CpwTlsSpectroscopyDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Wire decoding must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage156_cpw_bounds_and_validations() {
        let master = make_test_cpw_node(0x11);
        let target = make_test_cpw_node(0x22);
        let seed = [0x5Bu8; 32];
        let engine = CpwTlsSpectroscopyEngine::new(&seed);

        let calibrations = generate_test_calibrations(20);
        let telemetry = generate_test_telemetry(20);
        let prev_root = [0xBBu8; 32];

        // Epoch regression test
        let err_epoch = engine.execute_full_cpw_spectroscopy_lifecycle(
            2,
            1,
            PROFILE_ALUMINUM_ON_SILICON_TLS_SATURATION,
            &calibrations,
            &telemetry,
            &master,
            &target,
            &prev_root,
        );
        assert_eq!(
            err_epoch,
            Err(CpwTlsSpectroscopyError::NonMonotonicEpoch {
                previous: 2,
                offered: 1
            })
        );

        // Endpoint collision test
        let err_collision = engine.execute_full_cpw_spectroscopy_lifecycle(
            0,
            1,
            PROFILE_ALUMINUM_ON_SILICON_TLS_SATURATION,
            &calibrations,
            &telemetry,
            &master,
            &master,
            &prev_root,
        );
        assert_eq!(
            err_collision,
            Err(CpwTlsSpectroscopyError::EndpointCollision(master.0))
        );
    }

    #[test]
    fn test_stage156_cpw_16_point_tamper_matrix() {
        let master = make_test_cpw_node(0x33);
        let target = make_test_cpw_node(0x44);
        let seed = [0x5Cu8; 32];
        let engine = CpwTlsSpectroscopyEngine::new(&seed);

        let calibrations = generate_test_calibrations(18);
        let telemetry = generate_test_telemetry(18);
        let prev_root = [0xCCu8; 32];

        let desc = engine
            .execute_full_cpw_spectroscopy_lifecycle(
                1,
                2,
                PROFILE_TITANIUM_NITRIDE_KID_LOW_LOSS,
                &calibrations,
                &telemetry,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), 240);

        let tamper_offsets: [usize; 16] = [
            0,   // Magic byte 0
            1,   // Magic byte 1
            4,   // Version
            5,   // Flags
            6,   // Profile byte 0
            8,   // Epoch byte 0
            12,  // Segment count byte 0
            16,  // Resonance frequency byte 0
            20,  // Internal Q byte 0
            24,  // Loss tangent byte 0
            28,  // Circulating photons byte 0
            32,  // Mixing chamber temp byte 0
            36,  // Saturation field byte 0
            48,  // Master node byte 0
            112, // Merkle root byte 0
            208, // MAC byte 0
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xA5;
            let result = CpwTlsSpectroscopyDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at offset {} must be detected and rejected",
                offset
            );
        }
    }
}
