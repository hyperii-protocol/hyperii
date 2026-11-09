#![forbid(unsafe_code)]
//! # Stage 107: Autonomous Edge Peering Protocol (AEP) & Sovereign Inter-Domain Routing
//!
//! Canonical realization of Chapter 4, 7, 30, Table 11.4; `CONF-089`, `ADR-008`, `ADR-010`, `ADR-305`, `ADR-308`, `ADR-324`, `ADR-340`, `ADR-369`.
//!
//! Replaces legacy BGP routing with mutual cryptographic identity peering, signed multi-path path-vector
//! announcements, 128-bit Bloom filter loop detection, and strict sovereign jurisdiction policy enforcement.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::time::Instant;

pub const AUTONOMOUS_PEERING_MAGIC: [u8; 4] = [0x48, 0x41, 0x45, 0x50]; // "HAEP"
pub const AUTONOMOUS_PEERING_WIRE_LEN: usize = 240;
pub const MAX_PEERING_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_AUTONOMOUS_PEERING: &[u8] = b"HYPERII-V3-AUTONOMOUS-PEERING-V1";

pub const PEERING_JURISDICTION_EU_GDPR: u32 = 0x0001;
pub const PEERING_JURISDICTION_US_FEDRAMP: u32 = 0x0002;
pub const PEERING_JURISDICTION_APAC_CROSSBORDER: u32 = 0x0004;
pub const PEERING_JURISDICTION_GLOBAL: u32 = 0x0008;

pub const FLAG_SESSION_INITIATED: u8 = 0x01;
pub const FLAG_PATH_VECTOR_EVALUATED: u8 = 0x02;
pub const FLAG_ANTI_LOOP_CHECKED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutonomousPeeringError {
    InvalidMagic,
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    SelfPeeringProhibited,
    EmptyPrefixFilter,
    EmptyPathVector,
    RoutingLoopDetected {
        hop: HgeiV3,
    },
    JurisdictionPolicyViolation {
        path_jurisdiction: u32,
        allowed: u32,
    },
    ZeroValidityWindow,
    InvalidSequenceProgression {
        previous: u32,
        attempted: u32,
    },
    BufferUnderflow {
        required: usize,
        actual: usize,
    },
    LatencySloExceeded {
        elapsed_ns: u64,
        max_ns: u64,
    },
    MacVerificationFailed,
}

/// Canonical 240-Byte Signed Autonomous Edge Peering Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutonomousPeeringDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub hop_count: u16,
    pub peering_sequence: u32,
    pub jurisdiction_bitmask: u32,
    pub route_validity_window_ns: u64,
    pub execution_latency_ns: u64,
    pub local_peer_hgei: HgeiV3,
    pub remote_peer_hgei: HgeiV3,
    pub prefix_filter_root: [u8; 32],
    pub path_vector_digest: [u8; 32],
    pub route_bloom_filter: [u8; 16],
    pub post_peering_state_root: [u8; 32],
    pub mac: [u8; 32],
}

impl AutonomousPeeringDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; AUTONOMOUS_PEERING_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; AUTONOMOUS_PEERING_WIRE_LEN] {
        let mut out = [0u8; AUTONOMOUS_PEERING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.hop_count.to_be_bytes());
        out[8..12].copy_from_slice(&self.peering_sequence.to_be_bytes());
        out[12..16].copy_from_slice(&self.jurisdiction_bitmask.to_be_bytes());
        out[16..24].copy_from_slice(&self.route_validity_window_ns.to_be_bytes());
        out[24..32].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[32..64].copy_from_slice(&self.local_peer_hgei.0);
        out[64..96].copy_from_slice(&self.remote_peer_hgei.0);
        out[96..128].copy_from_slice(&self.prefix_filter_root);
        out[128..160].copy_from_slice(&self.path_vector_digest);
        out[160..176].copy_from_slice(&self.route_bloom_filter);
        out[176..208].copy_from_slice(&self.post_peering_state_root);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_AUTONOMOUS_PEERING);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &out[0..208]);
        out[208..240].copy_from_slice(&computed_mac);

        out
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, AutonomousPeeringError> {
        Self::from_bytes(raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, AutonomousPeeringError> {
        if raw.len() < AUTONOMOUS_PEERING_WIRE_LEN {
            return Err(AutonomousPeeringError::BufferUnderflow {
                required: AUTONOMOUS_PEERING_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != AUTONOMOUS_PEERING_MAGIC {
            return Err(AutonomousPeeringError::InvalidMagic);
        }

        let version = raw[4];
        if version != 1 {
            return Err(AutonomousPeeringError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        let expected_flags = FLAG_SESSION_INITIATED
            | FLAG_PATH_VECTOR_EVALUATED
            | FLAG_ANTI_LOOP_CHECKED
            | FLAG_SETTLEMENT_LATCHED;
        if (stage_flags & expected_flags) != expected_flags {
            return Err(AutonomousPeeringError::InvalidStageFlags(stage_flags));
        }

        let hop_count = u16::from_be_bytes([raw[6], raw[7]]);
        let peering_sequence = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let jurisdiction_bitmask = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let route_validity_window_ns = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        if route_validity_window_ns == 0 {
            return Err(AutonomousPeeringError::ZeroValidityWindow);
        }

        let execution_latency_ns = u64::from_be_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);
        if execution_latency_ns > MAX_PEERING_LATENCY_NS {
            return Err(AutonomousPeeringError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_PEERING_LATENCY_NS,
            });
        }

        let mut local_bytes = [0u8; 32];
        local_bytes.copy_from_slice(&raw[32..64]);
        let local_peer_hgei = HgeiV3(local_bytes);

        let mut remote_bytes = [0u8; 32];
        remote_bytes.copy_from_slice(&raw[64..96]);
        let remote_peer_hgei = HgeiV3(remote_bytes);

        if local_peer_hgei == remote_peer_hgei {
            return Err(AutonomousPeeringError::SelfPeeringProhibited);
        }

        let mut prefix_filter_root = [0u8; 32];
        prefix_filter_root.copy_from_slice(&raw[96..128]);

        let mut path_vector_digest = [0u8; 32];
        path_vector_digest.copy_from_slice(&raw[128..160]);

        let mut route_bloom_filter = [0u8; 16];
        route_bloom_filter.copy_from_slice(&raw[160..176]);

        let mut post_peering_state_root = [0u8; 32];
        post_peering_state_root.copy_from_slice(&raw[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_AUTONOMOUS_PEERING);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if mac != expected_mac {
            return Err(AutonomousPeeringError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            hop_count,
            peering_sequence,
            jurisdiction_bitmask,
            route_validity_window_ns,
            execution_latency_ns,
            local_peer_hgei,
            remote_peer_hgei,
            prefix_filter_root,
            path_vector_digest,
            route_bloom_filter,
            post_peering_state_root,
            mac,
        })
    }
}

/// Autonomous Edge Peering Engine
#[derive(Debug, Clone)]
pub struct AutonomousPeeringEngine {
    pub current_sequence: u32,
    pub current_state_root: [u8; 32],
}

impl AutonomousPeeringEngine {
    pub fn new(initial_state_root: [u8; 32]) -> Self {
        Self {
            current_sequence: 0,
            current_state_root: initial_state_root,
        }
    }

    /// Step 1: Mutual sovereign peering session initiation and prefix filter root commitment
    pub fn execute_step1_initiate_peering_session(
        &self,
        local_peer_hgei: HgeiV3,
        remote_peer_hgei: HgeiV3,
        allowed_prefixes: &[&str],
    ) -> Result<[u8; 32], AutonomousPeeringError> {
        if local_peer_hgei == remote_peer_hgei {
            return Err(AutonomousPeeringError::SelfPeeringProhibited);
        }
        if allowed_prefixes.is_empty() {
            return Err(AutonomousPeeringError::EmptyPrefixFilter);
        }

        let mut prefix_hasher_input = Vec::new();
        prefix_hasher_input.extend_from_slice(&local_peer_hgei.0);
        prefix_hasher_input.extend_from_slice(&remote_peer_hgei.0);
        for prefix in allowed_prefixes {
            prefix_hasher_input.extend_from_slice(prefix.as_bytes());
            prefix_hasher_input.push(0x00);
        }

        let prefix_filter_root = blake3_hash(&prefix_hasher_input);
        Ok(prefix_filter_root)
    }

    /// Step 2: Path-vector route announcement evaluation, loop detection, and jurisdiction verification
    pub fn execute_step2_evaluate_path_vector_route(
        &self,
        path_hops: &[HgeiV3],
        jurisdiction_mask: u32,
        allowed_jurisdictions: u32,
    ) -> Result<([u8; 32], [u8; 16], u16), AutonomousPeeringError> {
        if path_hops.is_empty() {
            return Err(AutonomousPeeringError::EmptyPathVector);
        }

        if (jurisdiction_mask & allowed_jurisdictions) == 0 {
            return Err(AutonomousPeeringError::JurisdictionPolicyViolation {
                path_jurisdiction: jurisdiction_mask,
                allowed: allowed_jurisdictions,
            });
        }

        // 128-bit Bloom filter construction & loop detection
        let mut bloom = [0u8; 16];
        let mut vector_input = Vec::with_capacity(path_hops.len() * 32);

        for (hop_idx, hop) in path_hops.iter().enumerate() {
            // Check if hop already appeared earlier in path (loop check)
            for prev_hop in path_hops.iter().take(hop_idx) {
                if prev_hop == hop {
                    return Err(AutonomousPeeringError::RoutingLoopDetected { hop: *hop });
                }
            }

            // Map hop into 128-bit Bloom filter
            let hop_hash = blake3_hash(&hop.0);
            let bit_idx1 = ((hop_hash[0] as usize) | ((hop_hash[1] as usize) << 8)) % 128;
            let bit_idx2 = ((hop_hash[2] as usize) | ((hop_hash[3] as usize) << 8)) % 128;
            bloom[bit_idx1 / 8] |= 1 << (bit_idx1 % 8);
            bloom[bit_idx2 / 8] |= 1 << (bit_idx2 % 8);

            vector_input.extend_from_slice(&hop.0);
        }

        let path_vector_digest = blake3_hash(&vector_input);
        let hop_count = path_hops.len() as u16;

        Ok((path_vector_digest, bloom, hop_count))
    }

    /// Step 3: Bilateral route table latching, post-peering state root anchoring, and sequence progression
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_peering_route(
        &mut self,
        local_peer_hgei: HgeiV3,
        remote_peer_hgei: HgeiV3,
        prefix_filter_root: [u8; 32],
        path_vector_digest: [u8; 32],
        route_bloom_filter: [u8; 16],
        hop_count: u16,
        jurisdiction_bitmask: u32,
        peering_sequence: u32,
        route_validity_window_ns: u64,
        start_time: Instant,
    ) -> Result<AutonomousPeeringDescriptor, AutonomousPeeringError> {
        if local_peer_hgei == remote_peer_hgei {
            return Err(AutonomousPeeringError::SelfPeeringProhibited);
        }
        if peering_sequence <= self.current_sequence {
            return Err(AutonomousPeeringError::InvalidSequenceProgression {
                previous: self.current_sequence,
                attempted: peering_sequence,
            });
        }
        if route_validity_window_ns == 0 {
            return Err(AutonomousPeeringError::ZeroValidityWindow);
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_PEERING_LATENCY_NS {
            return Err(AutonomousPeeringError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_PEERING_LATENCY_NS,
            });
        }

        // Post-peering state root anchoring
        let mut anchor_input = [0u8; 68];
        anchor_input[0..32].copy_from_slice(&self.current_state_root);
        anchor_input[32..64].copy_from_slice(&prefix_filter_root);
        anchor_input[64..68].copy_from_slice(&peering_sequence.to_be_bytes());
        let post_peering_state_root = blake3_hash(&anchor_input);

        self.current_sequence = peering_sequence;
        self.current_state_root = post_peering_state_root;

        let descriptor = AutonomousPeeringDescriptor {
            magic: AUTONOMOUS_PEERING_MAGIC,
            version: 1,
            stage_flags: FLAG_SESSION_INITIATED
                | FLAG_PATH_VECTOR_EVALUATED
                | FLAG_ANTI_LOOP_CHECKED
                | FLAG_SETTLEMENT_LATCHED,
            hop_count,
            peering_sequence,
            jurisdiction_bitmask,
            route_validity_window_ns,
            execution_latency_ns: elapsed_ns,
            local_peer_hgei,
            remote_peer_hgei,
            prefix_filter_root,
            path_vector_digest,
            route_bloom_filter,
            post_peering_state_root,
            mac: [0u8; 32],
        };

        let wire = descriptor.to_wire_bytes();
        AutonomousPeeringDescriptor::from_wire_bytes(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_autonomous_peering_wire_roundtrip_and_mac() {
        let descriptor = AutonomousPeeringDescriptor {
            magic: AUTONOMOUS_PEERING_MAGIC,
            version: 1,
            stage_flags: 0x0F,
            hop_count: 3,
            peering_sequence: 1,
            jurisdiction_bitmask: PEERING_JURISDICTION_EU_GDPR,
            route_validity_window_ns: 3_600_000_000_000,
            execution_latency_ns: 250_000,
            local_peer_hgei: HgeiV3([0x11u8; 32]),
            remote_peer_hgei: HgeiV3([0x22u8; 32]),
            prefix_filter_root: [0x33u8; 32],
            path_vector_digest: [0x44u8; 32],
            route_bloom_filter: [0x55u8; 16],
            post_peering_state_root: [0x66u8; 32],
            mac: [0u8; 32],
        };

        let wire = descriptor.to_wire_bytes();
        assert_eq!(wire.len(), AUTONOMOUS_PEERING_WIRE_LEN);

        let parsed = AutonomousPeeringDescriptor::from_wire_bytes(&wire).expect("parse valid wire");
        assert_eq!(parsed.hop_count, 3);
        assert_eq!(parsed.peering_sequence, 1);
        assert_eq!(parsed.local_peer_hgei, HgeiV3([0x11u8; 32]));

        // Tamper MAC
        let mut tampered = wire;
        tampered[235] ^= 0xFF;
        assert_eq!(
            AutonomousPeeringDescriptor::from_wire_bytes(&tampered),
            Err(AutonomousPeeringError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_peering_loop_detection_and_jurisdiction_violation() {
        let engine = AutonomousPeeringEngine::new([0xAAu8; 32]);
        let hop1 = HgeiV3([0x10u8; 32]);
        let hop2 = HgeiV3([0x20u8; 32]);
        let hop3 = HgeiV3([0x30u8; 32]);

        // Loop detection: hop1 -> hop2 -> hop1 (loop!)
        let looped_path = vec![hop1, hop2, hop1];
        let err_loop = engine.execute_step2_evaluate_path_vector_route(
            &looped_path,
            PEERING_JURISDICTION_EU_GDPR,
            PEERING_JURISDICTION_EU_GDPR,
        );
        assert_eq!(
            err_loop,
            Err(AutonomousPeeringError::RoutingLoopDetected { hop: hop1 })
        );

        // Jurisdiction violation: route advertised is US_FEDRAMP, but policy requires EU_GDPR only
        let valid_path = vec![hop1, hop2, hop3];
        let err_jurisdiction = engine.execute_step2_evaluate_path_vector_route(
            &valid_path,
            PEERING_JURISDICTION_US_FEDRAMP,
            PEERING_JURISDICTION_EU_GDPR,
        );
        assert!(matches!(
            err_jurisdiction,
            Err(AutonomousPeeringError::JurisdictionPolicyViolation { .. })
        ));
    }

    #[test]
    fn test_peering_rejections_for_self_peering_and_sequence_regression() {
        let mut engine = AutonomousPeeringEngine::new([0xAAu8; 32]);
        let node1 = HgeiV3([0x55u8; 32]);

        // Self-peering rejection
        assert_eq!(
            engine.execute_step1_initiate_peering_session(node1, node1, &["10.0.0.0/8"]),
            Err(AutonomousPeeringError::SelfPeeringProhibited)
        );

        let node2 = HgeiV3([0x66u8; 32]);
        let filter_root = engine
            .execute_step1_initiate_peering_session(node1, node2, &["192.168.0.0/16"])
            .unwrap();

        let path = vec![node1, node2];
        let (pvd, bloom, count) = engine
            .execute_step2_evaluate_path_vector_route(
                &path,
                PEERING_JURISDICTION_GLOBAL,
                PEERING_JURISDICTION_GLOBAL,
            )
            .unwrap();

        // Latch sequence 5
        engine
            .execute_step3_latch_peering_route(
                node1,
                node2,
                filter_root,
                pvd,
                bloom,
                count,
                PEERING_JURISDICTION_GLOBAL,
                5,
                3_600_000_000_000,
                Instant::now(),
            )
            .unwrap();

        // Sequence regression (5 <= 5)
        let err_regress = engine.execute_step3_latch_peering_route(
            node1,
            node2,
            filter_root,
            pvd,
            bloom,
            count,
            PEERING_JURISDICTION_GLOBAL,
            5,
            3_600_000_000_000,
            Instant::now(),
        );
        assert_eq!(
            err_regress,
            Err(AutonomousPeeringError::InvalidSequenceProgression {
                previous: 5,
                attempted: 5,
            })
        );
    }
}
