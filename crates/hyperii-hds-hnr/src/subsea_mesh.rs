#![forbid(unsafe_code)]
//! # Stage 122: Subsea Acoustic & Magneto-Inductive Extreme-Medium Mesh Routing Engine
//!
//! Master Specification Chapters 7, 27 & Table 7.4 (`CONF-104`, `ADR-005`, `ADR-008`,
//! `ADR-305`, `ADR-306`, `ADR-308`, `ADR-338`, `ADR-384`).
//!
//! Enables resilient mesh routing for autonomous underwater vehicles (AUVs), benthic seafloor
//! sensor arrays, and ice/subterranean nodes across RF-denied media using Hydro-Acoustic Sonar
//! ($c \approx 1500\text{ m/s}$), Ultra-Low-Frequency Magneto-Inductive (MI) waveguide coils,
//! and Blue-Green Subsea Optical laser bursts. Enforces thermocline sound-speed bounds,
//! acoustic multipath reverberation delay-spread limits, monotonic epoch progression, and
//! canonical 240-byte wire descriptors (`HSSM`) under `HYPERII-V3-SUBSEA-MESH-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const SUBSEA_MESH_MAGIC: [u8; 4] = [0x48, 0x53, 0x53, 0x4D]; // "HSSM"
pub const SUBSEA_MESH_WIRE_LEN: usize = 240;
pub const MAX_SUBSEA_MESH_LATENCY_NS: u64 = 10_000_000; // 10.0 ms local compute SLO bound
pub const DOMAIN_SUBSEA_MESH: &[u8] = b"HYPERII-V3-SUBSEA-MESH-V1";

pub const MEDIUM_HYDRO_ACOUSTIC_SONAR: u16 = 1;
pub const MEDIUM_MAGNETO_INDUCTIVE_ULF: u16 = 2;
pub const MEDIUM_BLUE_GREEN_OPTICAL: u16 = 3;
pub const MEDIUM_HYBRID_ACOUSTIC_OPTICAL: u16 = 4;

pub const MIN_SOUND_SPEED_MPS: u32 = 1_400;
pub const MAX_SOUND_SPEED_MPS: u32 = 1_600;
pub const MAX_MULTIPATH_DELAY_SPREAD_US: u32 = 250_000; // 250 ms reverberation limit

pub const FLAG_THERMOCLINE_PROFILED: u8 = 0x01;
pub const FLAG_ACOUSTIC_HOPS_ROUTED: u8 = 0x02;
pub const FLAG_REVERBERATION_BOUND_VERIFIED: u8 = 0x04;
pub const FLAG_SUBSEA_SETTLEMENT_LATCHED: u8 = 0x08;
pub const FLAG_ALL_SUBSEA_MESH_STAGES: u8 = FLAG_THERMOCLINE_PROFILED
    | FLAG_ACOUSTIC_HOPS_ROUTED
    | FLAG_REVERBERATION_BOUND_VERIFIED
    | FLAG_SUBSEA_SETTLEMENT_LATCHED;

/// Errors raised by the Subsea Acoustic & Magneto-Inductive Mesh Routing Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubseaMeshError {
    BufferUnderflow {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedMedium(u16),
    EmptyThermoclineSamples,
    EmptyRelayHops,
    InvalidSoundSpeed {
        actual_mps: u32,
        min_mps: u32,
        max_mps: u32,
    },
    ExcessiveMultipathDelaySpread {
        actual_us: u32,
        max_us: u32,
    },
    ZeroAcousticHopCount,
    ZeroEffectiveBitrate,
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

impl fmt::Display for SubseaMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "Subsea mesh descriptor buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid subsea mesh magic bytes: {m:02x?}"),
            Self::InvalidVersion(v) => write!(f, "unsupported subsea mesh version: {v}"),
            Self::InvalidStageFlags(fl) => {
                write!(f, "invalid subsea mesh lifecycle flags: 0x{fl:02x}")
            }
            Self::UnsupportedMedium(m) => write!(f, "unsupported subsea physical medium: {m}"),
            Self::EmptyThermoclineSamples => {
                write!(f, "thermocline sound velocity profile samples cannot be empty")
            }
            Self::EmptyRelayHops => write!(f, "subsea acoustic relay hop chain cannot be empty"),
            Self::InvalidSoundSpeed {
                actual_mps,
                min_mps,
                max_mps,
            } => write!(
                f,
                "sound velocity {actual_mps} m/s outside physical seawater range [{min_mps}..={max_mps}]"
            ),
            Self::ExcessiveMultipathDelaySpread { actual_us, max_us } => write!(
                f,
                "multipath delay spread {actual_us} us exceeds reverberation limit {max_us} us"
            ),
            Self::ZeroAcousticHopCount => write!(f, "subsea acoustic hop count must be > 0"),
            Self::ZeroEffectiveBitrate => write!(f, "subsea effective bitrate must be > 0 bps"),
            Self::IdenticalEndpoints => write!(
                f,
                "surface gateway and subsea AUV HGEI identities must be distinct"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "subsea mesh epoch regression: previous {previous}, attempted {attempted}"
            ),
            Self::InvalidReservedBytes => {
                write!(f, "subsea mesh reserved padding bytes must be zero")
            }
            Self::MacVerificationFailed => {
                write!(f, "subsea mesh keyed BLAKE3 MAC authentication failed")
            }
            Self::LatencySloExceeded { elapsed_ns, max_ns } => write!(
                f,
                "subsea mesh compute latency {elapsed_ns}ns exceeded SLO {max_ns}ns"
            ),
        }
    }
}

impl std::error::Error for SubseaMeshError {}

/// Bathythermograph / thermocline sound velocity profile sample for Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThermoclineLayerSample {
    pub depth_meters: u32,
    pub sound_speed_mps: u32,
    pub ambient_noise_db: u16,
    pub salinity_ppt: u16,
}

/// Subsea acoustic / magneto-inductive relay hop entry for Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubseaRelayHopEntry {
    pub hop_index: u32,
    pub relay_node_hgei: HgeiV3,
    pub multipath_delay_spread_us: u32,
    pub fec_parity_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 122 Subsea Extreme-Medium Mesh Routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubseaMeshDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub physical_medium: u16,
    pub subsea_epoch: u32,
    pub acoustic_hop_count: u32,
    pub operating_depth_meters: u32,
    pub multipath_delay_spread_us: u32,
    pub effective_bitrate_bps: u32,
    pub execution_latency_ns: u64,
    pub surface_gateway_hgei: HgeiV3,
    pub subsea_auv_hgei: HgeiV3,
    pub channel_profile_merkle_root: [u8; 32],
    pub hop_chain_digest: [u8; 32],
    pub post_routing_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl SubseaMeshDescriptor {
    fn derive_mac_key(gateway: &HgeiV3, auv: &HgeiV3) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(DOMAIN_SUBSEA_MESH.len() + 64);
        preimage.extend_from_slice(DOMAIN_SUBSEA_MESH);
        preimage.extend_from_slice(&gateway.0);
        preimage.extend_from_slice(&auv.0);
        blake3_hash(&preimage)
    }

    pub fn compute_mac(&self) -> [u8; 32] {
        let wire = self.to_wire_bytes_without_mac();
        let key = Self::derive_mac_key(&self.surface_gateway_hgei, &self.subsea_auv_hgei);
        blake3_keyed_hash(&key, &wire)
    }

    pub fn verify_mac(&self) -> Result<(), SubseaMeshError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(SubseaMeshError::MacVerificationFailed)
        }
    }

    fn to_wire_bytes_without_mac(&self) -> [u8; 208] {
        let mut buf = [0u8; 208];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.physical_medium.to_be_bytes());
        buf[8..12].copy_from_slice(&self.subsea_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.acoustic_hop_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.operating_depth_meters.to_be_bytes());
        buf[20..24].copy_from_slice(&self.multipath_delay_spread_us.to_be_bytes());
        buf[24..28].copy_from_slice(&self.effective_bitrate_bps.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.surface_gateway_hgei.0);
        buf[68..100].copy_from_slice(&self.subsea_auv_hgei.0);
        buf[100..132].copy_from_slice(&self.channel_profile_merkle_root);
        buf[132..164].copy_from_slice(&self.hop_chain_digest);
        buf[164..196].copy_from_slice(&self.post_routing_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf
    }

    pub fn to_wire_bytes(&self) -> [u8; SUBSEA_MESH_WIRE_LEN] {
        let mut out = [0u8; SUBSEA_MESH_WIRE_LEN];
        let header = self.to_wire_bytes_without_mac();
        out[0..208].copy_from_slice(&header);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SubseaMeshError> {
        if bytes.len() < SUBSEA_MESH_WIRE_LEN {
            return Err(SubseaMeshError::BufferUnderflow {
                expected: SUBSEA_MESH_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SUBSEA_MESH_MAGIC {
            return Err(SubseaMeshError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != 1 {
            return Err(SubseaMeshError::InvalidVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_SUBSEA_MESH_STAGES {
            return Err(SubseaMeshError::InvalidStageFlags(stage_flags));
        }

        let physical_medium = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&physical_medium) {
            return Err(SubseaMeshError::UnsupportedMedium(physical_medium));
        }

        let subsea_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if subsea_epoch == 0 {
            return Err(SubseaMeshError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let acoustic_hop_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if acoustic_hop_count == 0 {
            return Err(SubseaMeshError::ZeroAcousticHopCount);
        }

        let operating_depth_meters =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);

        let multipath_delay_spread_us =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if multipath_delay_spread_us > MAX_MULTIPATH_DELAY_SPREAD_US {
            return Err(SubseaMeshError::ExcessiveMultipathDelaySpread {
                actual_us: multipath_delay_spread_us,
                max_us: MAX_MULTIPATH_DELAY_SPREAD_US,
            });
        }

        let effective_bitrate_bps =
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if effective_bitrate_bps == 0 {
            return Err(SubseaMeshError::ZeroEffectiveBitrate);
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_SUBSEA_MESH_LATENCY_NS {
            return Err(SubseaMeshError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_SUBSEA_MESH_LATENCY_NS,
            });
        }

        let mut gateway = [0u8; 32];
        gateway.copy_from_slice(&bytes[36..68]);
        let mut auv = [0u8; 32];
        auv.copy_from_slice(&bytes[68..100]);
        if gateway == auv {
            return Err(SubseaMeshError::IdenticalEndpoints);
        }

        let mut channel_profile_merkle_root = [0u8; 32];
        channel_profile_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut hop_chain_digest = [0u8; 32];
        hop_chain_digest.copy_from_slice(&bytes[132..164]);

        let mut post_routing_state_root = [0u8; 32];
        post_routing_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(SubseaMeshError::InvalidReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            stage_flags,
            physical_medium,
            subsea_epoch,
            acoustic_hop_count,
            operating_depth_meters,
            multipath_delay_spread_us,
            effective_bitrate_bps,
            execution_latency_ns,
            surface_gateway_hgei: HgeiV3(gateway),
            subsea_auv_hgei: HgeiV3(auv),
            channel_profile_merkle_root,
            hop_chain_digest,
            post_routing_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine executing the 3-step Subsea Acoustic & Magneto-Inductive Mesh Routing lifecycle.
#[derive(Debug, Clone)]
pub struct SubseaMeshEngine {
    pub surface_gateway_hgei: HgeiV3,
    pub subsea_auv_hgei: HgeiV3,
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
}

impl SubseaMeshEngine {
    pub fn new(
        surface_gateway_hgei: HgeiV3,
        subsea_auv_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, SubseaMeshError> {
        if surface_gateway_hgei.0 == subsea_auv_hgei.0 {
            return Err(SubseaMeshError::IdenticalEndpoints);
        }
        Ok(Self {
            surface_gateway_hgei,
            subsea_auv_hgei,
            current_epoch: 0,
            current_state_root: genesis_state_root,
        })
    }

    /// Step 1: Validate physical medium and seawater sound velocity profile, then derive the Channel Profile Merkle Root.
    pub fn execute_step1_profile_thermocline_channel(
        &self,
        medium: u16,
        samples: &[ThermoclineLayerSample],
    ) -> Result<[u8; 32], SubseaMeshError> {
        if !(1..=4).contains(&medium) {
            return Err(SubseaMeshError::UnsupportedMedium(medium));
        }
        if samples.is_empty() {
            return Err(SubseaMeshError::EmptyThermoclineSamples);
        }

        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(samples.len());
        for s in samples {
            if !(MIN_SOUND_SPEED_MPS..=MAX_SOUND_SPEED_MPS).contains(&s.sound_speed_mps) {
                return Err(SubseaMeshError::InvalidSoundSpeed {
                    actual_mps: s.sound_speed_mps,
                    min_mps: MIN_SOUND_SPEED_MPS,
                    max_mps: MAX_SOUND_SPEED_MPS,
                });
            }
            let mut preimage = [0u8; 14];
            preimage[0..2].copy_from_slice(&medium.to_be_bytes());
            preimage[2..6].copy_from_slice(&s.depth_meters.to_be_bytes());
            preimage[6..10].copy_from_slice(&s.sound_speed_mps.to_be_bytes());
            preimage[10..12].copy_from_slice(&s.ambient_noise_db.to_be_bytes());
            preimage[12..14].copy_from_slice(&s.salinity_ppt.to_be_bytes());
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

    /// Step 2: Validate multi-hop subsea relay frames and derive the Acoustic Hop Chain Digest.
    pub fn execute_step2_route_acoustic_hop_chain(
        &self,
        payload_digest: &[u8; 32],
        hops: &[SubseaRelayHopEntry],
    ) -> Result<[u8; 32], SubseaMeshError> {
        if hops.is_empty() {
            return Err(SubseaMeshError::EmptyRelayHops);
        }

        let mut preimage =
            Vec::with_capacity(DOMAIN_SUBSEA_MESH.len() + 32 + hops.len() * (4 + 32 + 4 + 32));
        preimage.extend_from_slice(DOMAIN_SUBSEA_MESH);
        preimage.extend_from_slice(payload_digest);

        for h in hops {
            if h.multipath_delay_spread_us > MAX_MULTIPATH_DELAY_SPREAD_US {
                return Err(SubseaMeshError::ExcessiveMultipathDelaySpread {
                    actual_us: h.multipath_delay_spread_us,
                    max_us: MAX_MULTIPATH_DELAY_SPREAD_US,
                });
            }
            preimage.extend_from_slice(&h.hop_index.to_be_bytes());
            preimage.extend_from_slice(&h.relay_node_hgei.0);
            preimage.extend_from_slice(&h.multipath_delay_spread_us.to_be_bytes());
            preimage.extend_from_slice(&h.fec_parity_digest);
        }

        Ok(blake3_hash(&preimage))
    }

    /// Step 3: Advance monotonic subsea epoch, enforce delay spread bounds, and latch 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_subsea_mesh_state(
        &mut self,
        next_epoch: u32,
        medium: u16,
        acoustic_hop_count: u32,
        operating_depth_meters: u32,
        multipath_delay_spread_us: u32,
        effective_bitrate_bps: u32,
        channel_profile_root: [u8; 32],
        hop_chain_digest: [u8; 32],
    ) -> Result<SubseaMeshDescriptor, SubseaMeshError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(SubseaMeshError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if !(1..=4).contains(&medium) {
            return Err(SubseaMeshError::UnsupportedMedium(medium));
        }
        if acoustic_hop_count == 0 {
            return Err(SubseaMeshError::ZeroAcousticHopCount);
        }
        if multipath_delay_spread_us > MAX_MULTIPATH_DELAY_SPREAD_US {
            return Err(SubseaMeshError::ExcessiveMultipathDelaySpread {
                actual_us: multipath_delay_spread_us,
                max_us: MAX_MULTIPATH_DELAY_SPREAD_US,
            });
        }
        if effective_bitrate_bps == 0 {
            return Err(SubseaMeshError::ZeroEffectiveBitrate);
        }

        let mut state_preimage = Vec::with_capacity(32 * 5 + 4 * 5);
        state_preimage.extend_from_slice(&self.current_state_root);
        state_preimage.extend_from_slice(&channel_profile_root);
        state_preimage.extend_from_slice(&hop_chain_digest);
        state_preimage.extend_from_slice(&self.surface_gateway_hgei.0);
        state_preimage.extend_from_slice(&self.subsea_auv_hgei.0);
        state_preimage.extend_from_slice(&next_epoch.to_be_bytes());
        state_preimage.extend_from_slice(&acoustic_hop_count.to_be_bytes());
        state_preimage.extend_from_slice(&operating_depth_meters.to_be_bytes());
        state_preimage.extend_from_slice(&multipath_delay_spread_us.to_be_bytes());
        state_preimage.extend_from_slice(&effective_bitrate_bps.to_be_bytes());
        let post_routing_state_root = blake3_hash(&state_preimage);

        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_SUBSEA_MESH_LATENCY_NS {
            return Err(SubseaMeshError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_SUBSEA_MESH_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.current_state_root = post_routing_state_root;

        let mut desc = SubseaMeshDescriptor {
            magic: SUBSEA_MESH_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_SUBSEA_MESH_STAGES,
            physical_medium: medium,
            subsea_epoch: next_epoch,
            acoustic_hop_count,
            operating_depth_meters,
            multipath_delay_spread_us,
            effective_bitrate_bps,
            execution_latency_ns: elapsed_ns,
            surface_gateway_hgei: self.surface_gateway_hgei,
            subsea_auv_hgei: self.subsea_auv_hgei,
            channel_profile_merkle_root: channel_profile_root,
            hop_chain_digest,
            post_routing_state_root,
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
    fn test_subsea_mesh_unit_success() {
        let gateway = HgeiV3([0xA1u8; 32]);
        let auv = HgeiV3([0xA2u8; 32]);
        let mut engine = SubseaMeshEngine::new(gateway, auv, [0x33u8; 32]).unwrap();

        let samples = vec![
            ThermoclineLayerSample {
                depth_meters: 100,
                sound_speed_mps: 1_510,
                ambient_noise_db: 65,
                salinity_ppt: 35,
            },
            ThermoclineLayerSample {
                depth_meters: 1_200,
                sound_speed_mps: 1_485,
                ambient_noise_db: 58,
                salinity_ppt: 35,
            },
        ];

        let profile_root = engine
            .execute_step1_profile_thermocline_channel(MEDIUM_HYDRO_ACOUSTIC_SONAR, &samples)
            .unwrap();

        let hops: Vec<SubseaRelayHopEntry> = (0..3)
            .map(|i| SubseaRelayHopEntry {
                hop_index: i,
                relay_node_hgei: HgeiV3([(i as u8).wrapping_add(0x40); 32]),
                multipath_delay_spread_us: 32_000,
                fec_parity_digest: [(i as u8).wrapping_add(0x50); 32],
            })
            .collect();

        let hop_digest = engine
            .execute_step2_route_acoustic_hop_chain(&[0x77u8; 32], &hops)
            .unwrap();

        let desc = engine
            .execute_step3_latch_subsea_mesh_state(
                1,
                MEDIUM_HYDRO_ACOUSTIC_SONAR,
                3,
                1_200,
                32_000,
                24_000,
                profile_root,
                hop_digest,
            )
            .unwrap();

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), SUBSEA_MESH_WIRE_LEN);
        let decoded = SubseaMeshDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_subsea_mesh_unit_sound_speed_and_delay_spread_validation() {
        let gateway = HgeiV3([0xA1u8; 32]);
        let auv = HgeiV3([0xA2u8; 32]);
        let engine = SubseaMeshEngine::new(gateway, auv, [0x33u8; 32]).unwrap();

        let bad_sample = vec![ThermoclineLayerSample {
            depth_meters: 500,
            sound_speed_mps: 1_900,
            ambient_noise_db: 60,
            salinity_ppt: 35,
        }];
        assert!(matches!(
            engine.execute_step1_profile_thermocline_channel(
                MEDIUM_HYDRO_ACOUSTIC_SONAR,
                &bad_sample
            ),
            Err(SubseaMeshError::InvalidSoundSpeed { .. })
        ));

        let bad_hop = vec![SubseaRelayHopEntry {
            hop_index: 0,
            relay_node_hgei: HgeiV3([0x55; 32]),
            multipath_delay_spread_us: MAX_MULTIPATH_DELAY_SPREAD_US + 1,
            fec_parity_digest: [0x66; 32],
        }];
        assert!(matches!(
            engine.execute_step2_route_acoustic_hop_chain(&[0x77; 32], &bad_hop),
            Err(SubseaMeshError::ExcessiveMultipathDelaySpread { .. })
        ));
    }

    #[test]
    fn test_subsea_mesh_unit_epoch_regression_and_tamper() {
        let gateway = HgeiV3([0xA1u8; 32]);
        let auv = HgeiV3([0xA2u8; 32]);
        assert!(matches!(
            SubseaMeshEngine::new(gateway, gateway, [0x00; 32]),
            Err(SubseaMeshError::IdenticalEndpoints)
        ));

        let mut engine = SubseaMeshEngine::new(gateway, auv, [0x33u8; 32]).unwrap();
        let desc = engine
            .execute_step3_latch_subsea_mesh_state(
                3,
                MEDIUM_MAGNETO_INDUCTIVE_ULF,
                2,
                800,
                15_000,
                9_600,
                [0xAA; 32],
                [0xBB; 32],
            )
            .unwrap();

        assert!(matches!(
            engine.execute_step3_latch_subsea_mesh_state(
                3,
                MEDIUM_MAGNETO_INDUCTIVE_ULF,
                2,
                800,
                15_000,
                9_600,
                [0xAA; 32],
                [0xBB; 32],
            ),
            Err(SubseaMeshError::InvalidEpochProgression { .. })
        ));

        let mut tampered = desc.to_wire_bytes();
        tampered[10] ^= 0x01;
        assert!(matches!(
            SubseaMeshDescriptor::from_wire_bytes(&tampered),
            Err(SubseaMeshError::MacVerificationFailed)
        ));
    }
}
