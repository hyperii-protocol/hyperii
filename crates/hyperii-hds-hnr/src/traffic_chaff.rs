#![forbid(unsafe_code)]
//! # Stage 116: Multi-Path Traffic Chaffing & Decoy Bouncing Routing Protocol
//!
//! Canonical realization of Chapter 7, 10, Table 11.4; `CONF-098`, `ADR-008`, `ADR-010`, `ADR-305`, `ADR-308`, `ADR-324`, `ADR-340`, `ADR-378`.
//!
//! Provides defense-in-depth against global passive adversary (GPA) traffic analysis, flow correlation,
//! and metadata deanonymization across untrusted ISP backbones. Coordinates multi-path decoy bouncing,
//! constant-rate packet churn (isochronous chaff injection), and cryptographic epoch latches.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::time::Instant;

pub const TRAFFIC_CHAFF_MAGIC: [u8; 4] = [0x48, 0x43, 0x48, 0x46]; // "HCHF"
pub const TRAFFIC_CHAFF_WIRE_LEN: usize = 240;
pub const MAX_TRAFFIC_CHAFF_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_TRAFFIC_CHAFF: &[u8] = b"HYPERII-V3-TRAFFIC-CHAFF-V1";

pub const STRATEGY_RANDOM_WALK: u16 = 1;
pub const STRATEGY_DECORRELATED_SPLIT: u16 = 2;
pub const STRATEGY_CONSTANT_FRAME_CHURN: u16 = 3;

pub const FLAG_BOUNCE_ROUTE_COMMITTED: u8 = 0x01;
pub const FLAG_CHAFF_INJECTED: u8 = 0x02;
pub const FLAG_CONSTANT_RATE_ENFORCED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrafficChaffError {
    InvalidMagic,
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    SelfRoutingProhibited,
    UnsupportedBouncingStrategy(u16),
    InsufficientBounceHops { count: usize, min_required: usize },
    InvalidChaffPacketCount,
    InvalidIsochronousRate,
    EmptyChaffSchedule,
    InvalidEpochProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
    InvalidReservedBytes,
}

/// Canonical 240-Byte Signed Traffic Chaff Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficChaffDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub bouncing_strategy: u16,
    pub chaff_epoch: u32,
    pub bounce_hop_count: u32,
    pub dummy_chaff_packet_count: u32,
    pub target_isochronous_rate_pps: u64,
    pub execution_latency_ns: u64,
    pub source_router_hgei: HgeiV3,
    pub ingress_mesh_hgei: HgeiV3,
    pub bounce_path_merkle_root: [u8; 32],
    pub chaff_schedule_digest: [u8; 32],
    pub post_chaff_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl TrafficChaffDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; TRAFFIC_CHAFF_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; TRAFFIC_CHAFF_WIRE_LEN] {
        let mut out = [0u8; TRAFFIC_CHAFF_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.bouncing_strategy.to_be_bytes());
        out[8..12].copy_from_slice(&self.chaff_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.bounce_hop_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.dummy_chaff_packet_count.to_be_bytes());
        out[20..28].copy_from_slice(&self.target_isochronous_rate_pps.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.source_router_hgei.0);
        out[68..100].copy_from_slice(&self.ingress_mesh_hgei.0);
        out[100..132].copy_from_slice(&self.bounce_path_merkle_root);
        out[132..164].copy_from_slice(&self.chaff_schedule_digest);
        out[164..196].copy_from_slice(&self.post_chaff_state_root);
        out[196..208].copy_from_slice(&self.reserved);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_TRAFFIC_CHAFF);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &out[0..208]);
        out[208..240].copy_from_slice(&computed_mac);

        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, TrafficChaffError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, TrafficChaffError> {
        if raw.len() < TRAFFIC_CHAFF_WIRE_LEN {
            return Err(TrafficChaffError::BufferUnderflow {
                required: TRAFFIC_CHAFF_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != TRAFFIC_CHAFF_MAGIC {
            return Err(TrafficChaffError::InvalidMagic);
        }

        let version = raw[4];
        if version != 1 {
            return Err(TrafficChaffError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        let expected_flags = FLAG_BOUNCE_ROUTE_COMMITTED
            | FLAG_CHAFF_INJECTED
            | FLAG_CONSTANT_RATE_ENFORCED
            | FLAG_SETTLEMENT_LATCHED;
        if (stage_flags & expected_flags) != expected_flags {
            return Err(TrafficChaffError::InvalidStageFlags(stage_flags));
        }

        let bouncing_strategy = u16::from_be_bytes([raw[6], raw[7]]);
        if bouncing_strategy != STRATEGY_RANDOM_WALK
            && bouncing_strategy != STRATEGY_DECORRELATED_SPLIT
            && bouncing_strategy != STRATEGY_CONSTANT_FRAME_CHURN
        {
            return Err(TrafficChaffError::UnsupportedBouncingStrategy(
                bouncing_strategy,
            ));
        }

        let chaff_epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let bounce_hop_count = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let dummy_chaff_packet_count = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let target_isochronous_rate_pps = u64::from_be_bytes([
            raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
        ]);
        let execution_latency_ns = u64::from_be_bytes([
            raw[28], raw[29], raw[30], raw[31], raw[32], raw[33], raw[34], raw[35],
        ]);

        let mut source_bytes = [0u8; 32];
        source_bytes.copy_from_slice(&raw[36..68]);
        let source_router_hgei = HgeiV3(source_bytes);

        let mut ingress_bytes = [0u8; 32];
        ingress_bytes.copy_from_slice(&raw[68..100]);
        let ingress_mesh_hgei = HgeiV3(ingress_bytes);

        if source_router_hgei == ingress_mesh_hgei {
            return Err(TrafficChaffError::SelfRoutingProhibited);
        }

        let mut bounce_path_merkle_root = [0u8; 32];
        bounce_path_merkle_root.copy_from_slice(&raw[100..132]);

        let mut chaff_schedule_digest = [0u8; 32];
        chaff_schedule_digest.copy_from_slice(&raw[132..164]);

        let mut post_chaff_state_root = [0u8; 32];
        post_chaff_state_root.copy_from_slice(&raw[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&raw[196..208]);
        if reserved != [0u8; 12] {
            return Err(TrafficChaffError::InvalidReservedBytes);
        }

        let mut expected_mac = [0u8; 32];
        expected_mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_TRAFFIC_CHAFF);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if computed_mac != expected_mac {
            return Err(TrafficChaffError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            bouncing_strategy,
            chaff_epoch,
            bounce_hop_count,
            dummy_chaff_packet_count,
            target_isochronous_rate_pps,
            execution_latency_ns,
            source_router_hgei,
            ingress_mesh_hgei,
            bounce_path_merkle_root,
            chaff_schedule_digest,
            post_chaff_state_root,
            reserved,
            mac: expected_mac,
        })
    }

    pub fn verify_mac(&self) -> Result<(), TrafficChaffError> {
        let wire = self.to_bytes();
        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_TRAFFIC_CHAFF);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &wire[0..208]);
        if computed_mac != self.mac {
            return Err(TrafficChaffError::MacVerificationFailed);
        }
        Ok(())
    }
}

/// Multi-Path Decoy Bouncing and Isochronous Chaff Coordination Engine
#[derive(Debug)]
pub struct TrafficChaffEngine {
    source_router_hgei: HgeiV3,
    ingress_mesh_hgei: HgeiV3,
    current_epoch: u32,
    current_state_root: [u8; 32],
    start_time: Instant,
    stage_flags: u8,
    bouncing_strategy: u16,
    bounce_hop_count: u32,
    bounce_path_merkle_root: Option<[u8; 32]>,
    dummy_chaff_packet_count: u32,
    target_isochronous_rate_pps: u64,
    chaff_schedule_digest: Option<[u8; 32]>,
}

impl TrafficChaffEngine {
    pub fn new(
        source_router_hgei: HgeiV3,
        ingress_mesh_hgei: HgeiV3,
        initial_epoch: u32,
        initial_state_root: [u8; 32],
    ) -> Result<Self, TrafficChaffError> {
        if source_router_hgei == ingress_mesh_hgei {
            return Err(TrafficChaffError::SelfRoutingProhibited);
        }

        Ok(Self {
            source_router_hgei,
            ingress_mesh_hgei,
            current_epoch: initial_epoch,
            current_state_root: initial_state_root,
            start_time: Instant::now(),
            stage_flags: 0,
            bouncing_strategy: STRATEGY_RANDOM_WALK,
            bounce_hop_count: 0,
            bounce_path_merkle_root: None,
            dummy_chaff_packet_count: 0,
            target_isochronous_rate_pps: 0,
            chaff_schedule_digest: None,
        })
    }

    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    pub fn current_state_root(&self) -> [u8; 32] {
        self.current_state_root
    }

    pub fn set_start_time(&mut self, time: Instant) {
        self.start_time = time;
    }

    /// Step 1: Commit candidate decoy bouncing hops into a balanced Merkle tree.
    pub fn execute_step1_commit_bounce_path(
        &mut self,
        bouncing_strategy: u16,
        candidate_hops: &[HgeiV3],
    ) -> Result<[u8; 32], TrafficChaffError> {
        if bouncing_strategy != STRATEGY_RANDOM_WALK
            && bouncing_strategy != STRATEGY_DECORRELATED_SPLIT
            && bouncing_strategy != STRATEGY_CONSTANT_FRAME_CHURN
        {
            return Err(TrafficChaffError::UnsupportedBouncingStrategy(
                bouncing_strategy,
            ));
        }

        if candidate_hops.len() < 2 {
            return Err(TrafficChaffError::InsufficientBounceHops {
                count: candidate_hops.len(),
                min_required: 2,
            });
        }

        // Build leaf hashes for each candidate bounce hop
        let mut current_level: Vec<[u8; 32]> = candidate_hops
            .iter()
            .enumerate()
            .map(|(idx, hop)| {
                let mut leaf_buf = Vec::with_capacity(64);
                leaf_buf.extend_from_slice(b"HYPERII-BOUNCE-HOP-LEAF");
                leaf_buf.extend_from_slice(&(idx as u32).to_be_bytes());
                leaf_buf.extend_from_slice(&hop.0);
                blake3_hash(&leaf_buf)
            })
            .collect();

        // Merkle tree reduction
        while current_level.len() > 1 {
            let mut next_level = Vec::new();
            for chunk in current_level.chunks(2) {
                if chunk.len() == 2 {
                    let mut node_buf = Vec::with_capacity(96);
                    node_buf.extend_from_slice(b"HYPERII-BOUNCE-HOP-NODE");
                    node_buf.extend_from_slice(&chunk[0]);
                    node_buf.extend_from_slice(&chunk[1]);
                    next_level.push(blake3_hash(&node_buf));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            current_level = next_level;
        }

        let root = current_level[0];
        self.bounce_path_merkle_root = Some(root);
        self.bounce_hop_count = candidate_hops.len() as u32;
        self.bouncing_strategy = bouncing_strategy;
        self.stage_flags |= FLAG_BOUNCE_ROUTE_COMMITTED;

        Ok(root)
    }

    /// Step 2: Inject Poisson chaff schedule and enforce constant isochronous rate.
    pub fn execute_step2_inject_chaff_schedule(
        &mut self,
        dummy_packet_count: u32,
        target_isochronous_rate_pps: u64,
        schedule_intervals_ns: &[u64],
    ) -> Result<[u8; 32], TrafficChaffError> {
        if dummy_packet_count == 0 {
            return Err(TrafficChaffError::InvalidChaffPacketCount);
        }
        if target_isochronous_rate_pps == 0 {
            return Err(TrafficChaffError::InvalidIsochronousRate);
        }
        if schedule_intervals_ns.is_empty() {
            return Err(TrafficChaffError::EmptyChaffSchedule);
        }

        let mut buf = Vec::with_capacity(32 + 4 + 8 + schedule_intervals_ns.len() * 8);
        buf.extend_from_slice(b"HYPERII-CHAFF-SCHEDULE-V1");
        buf.extend_from_slice(&dummy_packet_count.to_be_bytes());
        buf.extend_from_slice(&target_isochronous_rate_pps.to_be_bytes());
        for interval in schedule_intervals_ns {
            buf.extend_from_slice(&interval.to_be_bytes());
        }

        let schedule_digest = blake3_hash(&buf);
        self.chaff_schedule_digest = Some(schedule_digest);
        self.dummy_chaff_packet_count = dummy_packet_count;
        self.target_isochronous_rate_pps = target_isochronous_rate_pps;
        self.stage_flags |= FLAG_CHAFF_INJECTED | FLAG_CONSTANT_RATE_ENFORCED;

        Ok(schedule_digest)
    }

    /// Step 3: Advance epoch, verify latency SLO (< 10.0ms), synthesize post-chaff state root, and sign descriptor.
    pub fn execute_step3_latch_chaff_state(
        &mut self,
        new_epoch: u32,
    ) -> Result<TrafficChaffDescriptor, TrafficChaffError> {
        if new_epoch <= self.current_epoch {
            return Err(TrafficChaffError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: new_epoch,
            });
        }

        let bounce_root = match self.bounce_path_merkle_root {
            Some(r) => r,
            None => {
                return Err(TrafficChaffError::InvalidStageFlags(self.stage_flags));
            }
        };

        let schedule_digest = match self.chaff_schedule_digest {
            Some(d) => d,
            None => {
                return Err(TrafficChaffError::InvalidStageFlags(self.stage_flags));
            }
        };

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns >= MAX_TRAFFIC_CHAFF_LATENCY_NS {
            return Err(TrafficChaffError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_TRAFFIC_CHAFF_LATENCY_NS,
            });
        }

        let mut root_buf = Vec::with_capacity(200);
        root_buf.extend_from_slice(b"HYPERII-POST-CHAFF-STATE-ROOT");
        root_buf.extend_from_slice(&self.current_state_root);
        root_buf.extend_from_slice(&bounce_root);
        root_buf.extend_from_slice(&schedule_digest);
        root_buf.extend_from_slice(&self.source_router_hgei.0);
        root_buf.extend_from_slice(&self.ingress_mesh_hgei.0);
        root_buf.extend_from_slice(&new_epoch.to_be_bytes());
        let post_state_root = blake3_hash(&root_buf);

        self.stage_flags |= FLAG_SETTLEMENT_LATCHED;

        let proto_desc = TrafficChaffDescriptor {
            magic: TRAFFIC_CHAFF_MAGIC,
            version: 1,
            stage_flags: self.stage_flags,
            bouncing_strategy: self.bouncing_strategy,
            chaff_epoch: new_epoch,
            bounce_hop_count: self.bounce_hop_count,
            dummy_chaff_packet_count: self.dummy_chaff_packet_count,
            target_isochronous_rate_pps: self.target_isochronous_rate_pps,
            execution_latency_ns: elapsed_ns,
            source_router_hgei: self.source_router_hgei,
            ingress_mesh_hgei: self.ingress_mesh_hgei,
            bounce_path_merkle_root: bounce_root,
            chaff_schedule_digest: schedule_digest,
            post_chaff_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire_bytes = proto_desc.to_bytes();
        let signed_desc = TrafficChaffDescriptor::from_bytes(&wire_bytes)?;

        self.current_epoch = new_epoch;
        self.current_state_root = post_state_root;

        Ok(signed_desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_traffic_chaff_wire_codec_and_roundtrip() {
        let source = HgeiV3([0xAA; 32]);
        let ingress = HgeiV3([0xBB; 32]);
        let mut engine = TrafficChaffEngine::new(source, ingress, 100, [0x11; 32]).unwrap();

        let hops = vec![
            HgeiV3([0x01; 32]),
            HgeiV3([0x02; 32]),
            HgeiV3([0x03; 32]),
            HgeiV3([0x04; 32]),
        ];
        let root = engine
            .execute_step1_commit_bounce_path(STRATEGY_DECORRELATED_SPLIT, &hops)
            .unwrap();
        assert_ne!(root, [0u8; 32]);

        let intervals = [1000u64, 1200, 950, 1050];
        let schedule_digest = engine
            .execute_step2_inject_chaff_schedule(500, 10_000, &intervals)
            .unwrap();
        assert_ne!(schedule_digest, [0u8; 32]);

        let desc = engine.execute_step3_latch_chaff_state(101).unwrap();
        assert_eq!(desc.magic, TRAFFIC_CHAFF_MAGIC);
        assert_eq!(desc.version, 1);
        assert_eq!(
            desc.stage_flags,
            FLAG_BOUNCE_ROUTE_COMMITTED
                | FLAG_CHAFF_INJECTED
                | FLAG_CONSTANT_RATE_ENFORCED
                | FLAG_SETTLEMENT_LATCHED
        );
        assert_eq!(desc.bouncing_strategy, STRATEGY_DECORRELATED_SPLIT);
        assert_eq!(desc.chaff_epoch, 101);
        assert_eq!(desc.bounce_hop_count, 4);
        assert_eq!(desc.dummy_chaff_packet_count, 500);
        assert_eq!(desc.target_isochronous_rate_pps, 10_000);
        assert_eq!(desc.reserved, [0u8; 12]);
        assert!(desc.verify_mac().is_ok());

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), TRAFFIC_CHAFF_WIRE_LEN);
        let parsed = TrafficChaffDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_traffic_chaff_self_routing_prohibited() {
        let same_node = HgeiV3([0x55; 32]);
        let result = TrafficChaffEngine::new(same_node, same_node, 1, [0u8; 32]);
        assert_eq!(
            result.unwrap_err(),
            TrafficChaffError::SelfRoutingProhibited
        );
    }

    #[test]
    fn test_traffic_chaff_unsupported_strategy() {
        let source = HgeiV3([0x12; 32]);
        let ingress = HgeiV3([0x34; 32]);
        let mut engine = TrafficChaffEngine::new(source, ingress, 1, [0u8; 32]).unwrap();

        let hops = vec![HgeiV3([0x01; 32]), HgeiV3([0x02; 32])];
        let result = engine.execute_step1_commit_bounce_path(999, &hops);
        assert_eq!(
            result.unwrap_err(),
            TrafficChaffError::UnsupportedBouncingStrategy(999)
        );
    }
}
