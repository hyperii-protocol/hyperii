#![forbid(unsafe_code)]
//! # Stage 124: Co-Packaged Silicon Photonics & Terahertz Die-to-Die WDM Interconnect Engine
//!
//! Master Specification Chapters 4, 6, 43 & Table 11.5 (`CONF-106`, `ADR-005`, `ADR-012`,
//! `ADR-301`, `ADR-308`, `ADR-309`, `ADR-321`, `ADR-386`).
//!
//! Provides zero-copy optical transport flit striping, Dense Wavelength-Division Multiplexing
//! (DWDM) silicon microring resonator calibration, and UCIe co-packaged optics / sub-THz
//! plasmonic die-to-die interconnect orchestration. Enforces C/O/L-Band wavelength bounds
//! ($1260\text{ nm} \le \lambda \le 1625\text{ nm}$), minimum Optical Signal-to-Noise Ratio
//! ($\ge 18.0\text{ dB}$), chromatic dispersion skew limits ($\le 50{,}000\text{ fs}$),
//! monotonic epoch progression, and canonical 240-byte wire descriptors (`HPHO`) under
//! `HYPERII-V3-PHOTONIC-INTERCONNECT-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const PHOTONIC_INTERCONNECT_MAGIC: [u8; 4] = [0x48, 0x50, 0x48, 0x4F]; // "HPHO"
pub const PHOTONIC_INTERCONNECT_WIRE_LEN: usize = 240;
pub const MAX_PHOTONIC_INTERCONNECT_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_PHOTONIC_INTERCONNECT: &[u8] = b"HYPERII-V3-PHOTONIC-INTERCONNECT-V1";

pub const FABRIC_SILICON_MICRORING_DWDM: u16 = 1;
pub const FABRIC_UCIE_CO_PACKAGED_OPTICS: u16 = 2;
pub const FABRIC_TERAHERTZ_PLASMONIC_WAVEGUIDE: u16 = 3;
pub const FABRIC_HOLLOW_CORE_PHOTONIC_CRYSTAL: u16 = 4;

pub const MIN_WAVELENGTH_PM: u32 = 1_260_000; // 1260.0 nm O-Band lower limit
pub const MAX_WAVELENGTH_PM: u32 = 1_625_000; // 1625.0 nm L-Band upper limit
pub const MIN_OPTICAL_SNR_CB: u16 = 180; // 18.0 dB minimum OSNR (in centibels)
pub const MAX_DISPERSION_SKEW_FS: u32 = 50_000; // 50.0 ps (50,000 fs) max chromatic dispersion skew

pub const FLAG_WDM_GRID_CALIBRATED: u8 = 0x01;
pub const FLAG_PHOTONIC_FLITS_STRIPED: u8 = 0x02;
pub const FLAG_DISPERSION_SKEW_VERIFIED: u8 = 0x04;
pub const FLAG_PHOTONIC_SETTLEMENT_LATCHED: u8 = 0x08;
pub const FLAG_ALL_PHOTONIC_INTERCONNECT_STAGES: u8 = FLAG_WDM_GRID_CALIBRATED
    | FLAG_PHOTONIC_FLITS_STRIPED
    | FLAG_DISPERSION_SKEW_VERIFIED
    | FLAG_PHOTONIC_SETTLEMENT_LATCHED;

/// Errors raised by the Co-Packaged Silicon Photonics & WDM Interconnect Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhotonicInterconnectError {
    BufferUnderflow {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedFabricType(u16),
    EmptyWdmChannels,
    EmptyFlitStripes,
    OutOfBandWavelength {
        actual_pm: u32,
        min_pm: u32,
        max_pm: u32,
    },
    InsufficientOpticalSnr {
        actual_cb: u16,
        min_required_cb: u16,
    },
    ExcessiveDispersionSkew {
        actual_fs: u32,
        max_allowed_fs: u32,
    },
    ZeroLambdaChannelMask,
    ZeroActiveLambdaChannels,
    ZeroStripedFlitCount,
    ZeroAggregateBandwidth,
    IdenticalEndpoints,
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    InvalidReservedBytes,
    MacVerificationFailed,
    LatencySloExceeded {
        elapsed_ns: u64,
        max_ns: u64,
    },
}

impl fmt::Display for PhotonicInterconnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "Photonic interconnect descriptor buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid photonic interconnect magic bytes: {m:02x?}"),
            Self::InvalidVersion(v) => write!(f, "unsupported photonic interconnect version: {v}"),
            Self::InvalidStageFlags(fl) => {
                write!(f, "invalid photonic interconnect lifecycle flags: 0x{fl:02x}")
            }
            Self::UnsupportedFabricType(ft) => {
                write!(f, "unsupported photonic waveguide fabric type: {ft}")
            }
            Self::EmptyWdmChannels => write!(f, "WDM optical lambda channel grid cannot be empty"),
            Self::EmptyFlitStripes => write!(f, "photonic flit stripe entries cannot be empty"),
            Self::OutOfBandWavelength {
                actual_pm,
                min_pm,
                max_pm,
            } => write!(
                f,
                "optical wavelength {actual_pm} pm outside telecom O/C/L-band [{min_pm}..={max_pm}] pm"
            ),
            Self::InsufficientOpticalSnr {
                actual_cb,
                min_required_cb,
            } => write!(
                f,
                "optical SNR {actual_cb} cB below minimum required {min_required_cb} cB"
            ),
            Self::ExcessiveDispersionSkew {
                actual_fs,
                max_allowed_fs,
            } => write!(
                f,
                "chromatic dispersion skew {actual_fs} fs exceeds max allowed {max_allowed_fs} fs"
            ),
            Self::ZeroLambdaChannelMask => {
                write!(f, "photonic flit lambda channel mask must be non-zero")
            }
            Self::ZeroActiveLambdaChannels => {
                write!(f, "active WDM lambda channel count must be > 0")
            }
            Self::ZeroStripedFlitCount => write!(f, "striped photonic flit count must be > 0"),
            Self::ZeroAggregateBandwidth => {
                write!(f, "photonic aggregate bandwidth must be > 0 Gbps")
            }
            Self::IdenticalEndpoints => write!(
                f,
                "source chiplet and target chiplet HGEI identities must be distinct"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "photonic interconnect epoch regression: previous {previous}, attempted {attempted}"
            ),
            Self::InvalidReservedBytes => {
                write!(f, "photonic interconnect reserved padding bytes must be zero")
            }
            Self::MacVerificationFailed => {
                write!(f, "photonic interconnect keyed BLAKE3 MAC authentication failed")
            }
            Self::LatencySloExceeded { elapsed_ns, max_ns } => write!(
                f,
                "photonic interconnect compute latency {elapsed_ns}ns exceeded SLO {max_ns}ns"
            ),
        }
    }
}

impl std::error::Error for PhotonicInterconnectError {}

/// Dense Wavelength-Division Multiplexing (DWDM) optical carrier channel entry for Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WdmLambdaChannelEntry {
    pub channel_index: u16,
    pub wavelength_pm: u32,
    pub optical_snr_cb: u16,
    pub ring_heater_dac_mv: u16,
}

/// Striped photonic transport flit entry across parallel WDM wavelengths for Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicFlitStripeEntry {
    pub flit_sequence: u64,
    pub lambda_channel_mask: u64,
    pub chromatic_dispersion_fs: u32,
    pub flit_payload_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 124 Photonic Interconnect execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicInterconnectDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub photonic_fabric_type: u16,
    pub photonic_epoch: u32,
    pub active_lambda_channels: u32,
    pub striped_flit_count: u32,
    pub chromatic_dispersion_skew_fs: u32,
    pub aggregate_bandwidth_gbps: u32,
    pub execution_latency_ns: u64,
    pub source_chiplet_hgei: HgeiV3,
    pub target_chiplet_hgei: HgeiV3,
    pub wdm_grid_merkle_root: [u8; 32],
    pub flit_stripe_digest: [u8; 32],
    pub post_fabric_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl PhotonicInterconnectDescriptor {
    fn derive_mac_key(source_die: &HgeiV3, target_die: &HgeiV3) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(DOMAIN_PHOTONIC_INTERCONNECT.len() + 64);
        preimage.extend_from_slice(DOMAIN_PHOTONIC_INTERCONNECT);
        preimage.extend_from_slice(&source_die.0);
        preimage.extend_from_slice(&target_die.0);
        blake3_hash(&preimage)
    }

    pub fn compute_mac(&self) -> [u8; 32] {
        let wire = self.to_wire_bytes_without_mac();
        let key = Self::derive_mac_key(&self.source_chiplet_hgei, &self.target_chiplet_hgei);
        blake3_keyed_hash(&key, &wire)
    }

    pub fn verify_mac(&self) -> Result<(), PhotonicInterconnectError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(PhotonicInterconnectError::MacVerificationFailed)
        }
    }

    fn to_wire_bytes_without_mac(&self) -> [u8; 208] {
        let mut buf = [0u8; 208];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.photonic_fabric_type.to_be_bytes());
        buf[8..12].copy_from_slice(&self.photonic_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.active_lambda_channels.to_be_bytes());
        buf[16..20].copy_from_slice(&self.striped_flit_count.to_be_bytes());
        buf[20..24].copy_from_slice(&self.chromatic_dispersion_skew_fs.to_be_bytes());
        buf[24..28].copy_from_slice(&self.aggregate_bandwidth_gbps.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.source_chiplet_hgei.0);
        buf[68..100].copy_from_slice(&self.target_chiplet_hgei.0);
        buf[100..132].copy_from_slice(&self.wdm_grid_merkle_root);
        buf[132..164].copy_from_slice(&self.flit_stripe_digest);
        buf[164..196].copy_from_slice(&self.post_fabric_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf
    }

    pub fn to_wire_bytes(&self) -> [u8; PHOTONIC_INTERCONNECT_WIRE_LEN] {
        let mut out = [0u8; PHOTONIC_INTERCONNECT_WIRE_LEN];
        let header = self.to_wire_bytes_without_mac();
        out[0..208].copy_from_slice(&header);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, PhotonicInterconnectError> {
        if bytes.len() < PHOTONIC_INTERCONNECT_WIRE_LEN {
            return Err(PhotonicInterconnectError::BufferUnderflow {
                expected: PHOTONIC_INTERCONNECT_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != PHOTONIC_INTERCONNECT_MAGIC {
            return Err(PhotonicInterconnectError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != 1 {
            return Err(PhotonicInterconnectError::InvalidVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_PHOTONIC_INTERCONNECT_STAGES {
            return Err(PhotonicInterconnectError::InvalidStageFlags(stage_flags));
        }

        let photonic_fabric_type = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&photonic_fabric_type) {
            return Err(PhotonicInterconnectError::UnsupportedFabricType(
                photonic_fabric_type,
            ));
        }

        let photonic_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if photonic_epoch == 0 {
            return Err(PhotonicInterconnectError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let active_lambda_channels =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if active_lambda_channels == 0 {
            return Err(PhotonicInterconnectError::ZeroActiveLambdaChannels);
        }

        let striped_flit_count = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if striped_flit_count == 0 {
            return Err(PhotonicInterconnectError::ZeroStripedFlitCount);
        }

        let chromatic_dispersion_skew_fs =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if chromatic_dispersion_skew_fs > MAX_DISPERSION_SKEW_FS {
            return Err(PhotonicInterconnectError::ExcessiveDispersionSkew {
                actual_fs: chromatic_dispersion_skew_fs,
                max_allowed_fs: MAX_DISPERSION_SKEW_FS,
            });
        }

        let aggregate_bandwidth_gbps =
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if aggregate_bandwidth_gbps == 0 {
            return Err(PhotonicInterconnectError::ZeroAggregateBandwidth);
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_PHOTONIC_INTERCONNECT_LATENCY_NS {
            return Err(PhotonicInterconnectError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_PHOTONIC_INTERCONNECT_LATENCY_NS,
            });
        }

        let mut source_die = [0u8; 32];
        source_die.copy_from_slice(&bytes[36..68]);
        let mut target_die = [0u8; 32];
        target_die.copy_from_slice(&bytes[68..100]);
        if source_die == target_die {
            return Err(PhotonicInterconnectError::IdenticalEndpoints);
        }

        let mut wdm_grid_merkle_root = [0u8; 32];
        wdm_grid_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut flit_stripe_digest = [0u8; 32];
        flit_stripe_digest.copy_from_slice(&bytes[132..164]);

        let mut post_fabric_state_root = [0u8; 32];
        post_fabric_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(PhotonicInterconnectError::InvalidReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            stage_flags,
            photonic_fabric_type,
            photonic_epoch,
            active_lambda_channels,
            striped_flit_count,
            chromatic_dispersion_skew_fs,
            aggregate_bandwidth_gbps,
            execution_latency_ns,
            source_chiplet_hgei: HgeiV3(source_die),
            target_chiplet_hgei: HgeiV3(target_die),
            wdm_grid_merkle_root,
            flit_stripe_digest,
            post_fabric_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine executing the 3-step Co-Packaged Silicon Photonics & WDM Interconnect lifecycle.
#[derive(Debug, Clone)]
pub struct PhotonicInterconnectEngine {
    pub source_chiplet_hgei: HgeiV3,
    pub target_chiplet_hgei: HgeiV3,
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
}

impl PhotonicInterconnectEngine {
    pub fn new(
        source_chiplet_hgei: HgeiV3,
        target_chiplet_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, PhotonicInterconnectError> {
        if source_chiplet_hgei.0 == target_chiplet_hgei.0 {
            return Err(PhotonicInterconnectError::IdenticalEndpoints);
        }
        Ok(Self {
            source_chiplet_hgei,
            target_chiplet_hgei,
            current_epoch: 0,
            current_state_root: genesis_state_root,
        })
    }

    /// Step 1: Validate photonic waveguide fabric, wavelength bounds, and OSNR, then compute the WDM Grid Merkle Root.
    pub fn execute_step1_calibrate_wdm_lambda_grid(
        &self,
        fabric_type: u16,
        channels: &[WdmLambdaChannelEntry],
    ) -> Result<[u8; 32], PhotonicInterconnectError> {
        if !(1..=4).contains(&fabric_type) {
            return Err(PhotonicInterconnectError::UnsupportedFabricType(
                fabric_type,
            ));
        }
        if channels.is_empty() {
            return Err(PhotonicInterconnectError::EmptyWdmChannels);
        }

        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(channels.len());
        for ch in channels {
            if !(MIN_WAVELENGTH_PM..=MAX_WAVELENGTH_PM).contains(&ch.wavelength_pm) {
                return Err(PhotonicInterconnectError::OutOfBandWavelength {
                    actual_pm: ch.wavelength_pm,
                    min_pm: MIN_WAVELENGTH_PM,
                    max_pm: MAX_WAVELENGTH_PM,
                });
            }
            if ch.optical_snr_cb < MIN_OPTICAL_SNR_CB {
                return Err(PhotonicInterconnectError::InsufficientOpticalSnr {
                    actual_cb: ch.optical_snr_cb,
                    min_required_cb: MIN_OPTICAL_SNR_CB,
                });
            }
            let mut preimage = [0u8; 12];
            preimage[0..2].copy_from_slice(&fabric_type.to_be_bytes());
            preimage[2..4].copy_from_slice(&ch.channel_index.to_be_bytes());
            preimage[4..8].copy_from_slice(&ch.wavelength_pm.to_be_bytes());
            preimage[8..10].copy_from_slice(&ch.optical_snr_cb.to_be_bytes());
            preimage[10..12].copy_from_slice(&ch.ring_heater_dac_mv.to_be_bytes());
            layer.push(blake3_hash(&preimage));
        }

        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for pair in layer.chunks(2) {
                let mut node = [0u8; 64];
                node[0..32].copy_from_slice(&pair[0]);
                if pair.len() == 2 {
                    node[32..64].copy_from_slice(&pair[1]);
                } else {
                    node[32..64].copy_from_slice(&pair[0]);
                }
                next.push(blake3_hash(&node));
            }
            layer = next;
        }

        Ok(layer[0])
    }

    /// Step 2: Stripe transport flits across WDM wavelengths, enforce dispersion skew bounds, and derive Flit Stripe Digest.
    pub fn execute_step2_stripe_photonic_flits(
        &self,
        flits: &[PhotonicFlitStripeEntry],
    ) -> Result<[u8; 32], PhotonicInterconnectError> {
        if flits.is_empty() {
            return Err(PhotonicInterconnectError::EmptyFlitStripes);
        }

        let mut preimage =
            Vec::with_capacity(DOMAIN_PHOTONIC_INTERCONNECT.len() + flits.len() * (8 + 8 + 4 + 32));
        preimage.extend_from_slice(DOMAIN_PHOTONIC_INTERCONNECT);

        for flit in flits {
            if flit.lambda_channel_mask == 0 {
                return Err(PhotonicInterconnectError::ZeroLambdaChannelMask);
            }
            if flit.chromatic_dispersion_fs > MAX_DISPERSION_SKEW_FS {
                return Err(PhotonicInterconnectError::ExcessiveDispersionSkew {
                    actual_fs: flit.chromatic_dispersion_fs,
                    max_allowed_fs: MAX_DISPERSION_SKEW_FS,
                });
            }
            preimage.extend_from_slice(&flit.flit_sequence.to_be_bytes());
            preimage.extend_from_slice(&flit.lambda_channel_mask.to_be_bytes());
            preimage.extend_from_slice(&flit.chromatic_dispersion_fs.to_be_bytes());
            preimage.extend_from_slice(&flit.flit_payload_digest);
        }

        Ok(blake3_hash(&preimage))
    }

    /// Step 3: Advance monotonic photonic epoch, anchor post-fabric state root, and latch 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_photonic_fabric_state(
        &mut self,
        next_epoch: u32,
        fabric_type: u16,
        active_lambda_channels: u32,
        striped_flit_count: u32,
        chromatic_dispersion_skew_fs: u32,
        aggregate_bandwidth_gbps: u32,
        wdm_grid_root: [u8; 32],
        flit_stripe_digest: [u8; 32],
    ) -> Result<PhotonicInterconnectDescriptor, PhotonicInterconnectError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(PhotonicInterconnectError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if !(1..=4).contains(&fabric_type) {
            return Err(PhotonicInterconnectError::UnsupportedFabricType(
                fabric_type,
            ));
        }
        if active_lambda_channels == 0 {
            return Err(PhotonicInterconnectError::ZeroActiveLambdaChannels);
        }
        if striped_flit_count == 0 {
            return Err(PhotonicInterconnectError::ZeroStripedFlitCount);
        }
        if chromatic_dispersion_skew_fs > MAX_DISPERSION_SKEW_FS {
            return Err(PhotonicInterconnectError::ExcessiveDispersionSkew {
                actual_fs: chromatic_dispersion_skew_fs,
                max_allowed_fs: MAX_DISPERSION_SKEW_FS,
            });
        }
        if aggregate_bandwidth_gbps == 0 {
            return Err(PhotonicInterconnectError::ZeroAggregateBandwidth);
        }

        let mut state_preimage = Vec::with_capacity(32 * 5 + 4 * 5);
        state_preimage.extend_from_slice(&self.current_state_root);
        state_preimage.extend_from_slice(&wdm_grid_root);
        state_preimage.extend_from_slice(&flit_stripe_digest);
        state_preimage.extend_from_slice(&self.source_chiplet_hgei.0);
        state_preimage.extend_from_slice(&self.target_chiplet_hgei.0);
        state_preimage.extend_from_slice(&next_epoch.to_be_bytes());
        state_preimage.extend_from_slice(&active_lambda_channels.to_be_bytes());
        state_preimage.extend_from_slice(&striped_flit_count.to_be_bytes());
        state_preimage.extend_from_slice(&chromatic_dispersion_skew_fs.to_be_bytes());
        state_preimage.extend_from_slice(&aggregate_bandwidth_gbps.to_be_bytes());
        let post_fabric_state_root = blake3_hash(&state_preimage);

        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_PHOTONIC_INTERCONNECT_LATENCY_NS {
            return Err(PhotonicInterconnectError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_PHOTONIC_INTERCONNECT_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.current_state_root = post_fabric_state_root;

        let mut desc = PhotonicInterconnectDescriptor {
            magic: PHOTONIC_INTERCONNECT_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_PHOTONIC_INTERCONNECT_STAGES,
            photonic_fabric_type: fabric_type,
            photonic_epoch: next_epoch,
            active_lambda_channels,
            striped_flit_count,
            chromatic_dispersion_skew_fs,
            aggregate_bandwidth_gbps,
            execution_latency_ns: elapsed_ns,
            source_chiplet_hgei: self.source_chiplet_hgei,
            target_chiplet_hgei: self.target_chiplet_hgei,
            wdm_grid_merkle_root: wdm_grid_root,
            flit_stripe_digest,
            post_fabric_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };
        desc.mac = desc.compute_mac();
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_photonic_interconnect_unit_success() {
        let src_die = HgeiV3([0xE1u8; 32]);
        let dst_die = HgeiV3([0xE2u8; 32]);
        let mut engine = PhotonicInterconnectEngine::new(src_die, dst_die, [0x22u8; 32]).unwrap();

        let channels: Vec<WdmLambdaChannelEntry> = (0..8)
            .map(|i| WdmLambdaChannelEntry {
                channel_index: i,
                wavelength_pm: 1_550_000 + (i as u32) * 800,
                optical_snr_cb: 260,
                ring_heater_dac_mv: 850 + i * 10,
            })
            .collect();

        let wdm_root = engine
            .execute_step1_calibrate_wdm_lambda_grid(FABRIC_SILICON_MICRORING_DWDM, &channels)
            .unwrap();

        let flits: Vec<PhotonicFlitStripeEntry> = (0..4)
            .map(|seq| PhotonicFlitStripeEntry {
                flit_sequence: seq,
                lambda_channel_mask: 0xFF,
                chromatic_dispersion_fs: 4_200,
                flit_payload_digest: [(seq as u8).wrapping_add(0x51); 32],
            })
            .collect();

        let stripe_digest = engine.execute_step2_stripe_photonic_flits(&flits).unwrap();

        let desc = engine
            .execute_step3_latch_photonic_fabric_state(
                1,
                FABRIC_SILICON_MICRORING_DWDM,
                8,
                64,
                4_200,
                1_600,
                wdm_root,
                stripe_digest,
            )
            .unwrap();

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), PHOTONIC_INTERCONNECT_WIRE_LEN);
        let decoded = PhotonicInterconnectDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_photonic_interconnect_unit_wavelength_and_dispersion_validation() {
        let src_die = HgeiV3([0xE1u8; 32]);
        let dst_die = HgeiV3([0xE2u8; 32]);
        let engine = PhotonicInterconnectEngine::new(src_die, dst_die, [0x22u8; 32]).unwrap();

        let bad_lambda = vec![WdmLambdaChannelEntry {
            channel_index: 0,
            wavelength_pm: MIN_WAVELENGTH_PM - 1,
            optical_snr_cb: 240,
            ring_heater_dac_mv: 800,
        }];
        assert!(matches!(
            engine.execute_step1_calibrate_wdm_lambda_grid(
                FABRIC_SILICON_MICRORING_DWDM,
                &bad_lambda
            ),
            Err(PhotonicInterconnectError::OutOfBandWavelength { .. })
        ));

        let bad_snr = vec![WdmLambdaChannelEntry {
            channel_index: 0,
            wavelength_pm: 1_550_000,
            optical_snr_cb: MIN_OPTICAL_SNR_CB - 1,
            ring_heater_dac_mv: 800,
        }];
        assert!(matches!(
            engine.execute_step1_calibrate_wdm_lambda_grid(FABRIC_SILICON_MICRORING_DWDM, &bad_snr),
            Err(PhotonicInterconnectError::InsufficientOpticalSnr { .. })
        ));

        let bad_flit = vec![PhotonicFlitStripeEntry {
            flit_sequence: 1,
            lambda_channel_mask: 0x0F,
            chromatic_dispersion_fs: MAX_DISPERSION_SKEW_FS + 1,
            flit_payload_digest: [0x77; 32],
        }];
        assert!(matches!(
            engine.execute_step2_stripe_photonic_flits(&bad_flit),
            Err(PhotonicInterconnectError::ExcessiveDispersionSkew { .. })
        ));
    }

    #[test]
    fn test_photonic_interconnect_unit_epoch_regression_and_tamper() {
        let src_die = HgeiV3([0xE1u8; 32]);
        let dst_die = HgeiV3([0xE2u8; 32]);
        assert!(matches!(
            PhotonicInterconnectEngine::new(src_die, src_die, [0x00; 32]),
            Err(PhotonicInterconnectError::IdenticalEndpoints)
        ));

        let mut engine = PhotonicInterconnectEngine::new(src_die, dst_die, [0x22u8; 32]).unwrap();
        let desc = engine
            .execute_step3_latch_photonic_fabric_state(
                2,
                FABRIC_UCIE_CO_PACKAGED_OPTICS,
                16,
                128,
                3_500,
                3_200,
                [0xAA; 32],
                [0xBB; 32],
            )
            .unwrap();

        assert!(matches!(
            engine.execute_step3_latch_photonic_fabric_state(
                2,
                FABRIC_UCIE_CO_PACKAGED_OPTICS,
                16,
                128,
                3_500,
                3_200,
                [0xAA; 32],
                [0xBB; 32],
            ),
            Err(PhotonicInterconnectError::InvalidEpochProgression { .. })
        ));

        let mut tampered = desc.to_wire_bytes();
        tampered[10] ^= 0x01;
        assert!(matches!(
            PhotonicInterconnectDescriptor::from_wire_bytes(&tampered),
            Err(PhotonicInterconnectError::MacVerificationFailed)
        ));
    }
}
