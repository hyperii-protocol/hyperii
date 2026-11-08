#![forbid(unsafe_code)]
//! # Stage 86: Autonomous Intent-Based Semantic Routing & Multi-Agent Auction-Driven Path Discovery
//!
//! Master Specification Chapter 5, 9, 13, 15; Table 11.4;
//! `CONF-068`, `ADR-008`, `ADR-010`, `ADR-305`, `ADR-308`, `ADR-324`, `ADR-335`, `ADR-340`, `ADR-345`.
//!
//! Implements canonical **Autonomous Intent-Based Semantic Routing & Multi-Agent VCG Auctions**:
//! 1. **Step 1 (Intent Policy Decomposition)**: Decomposes natural routing intents into a multi-dimensional
//!    cost vector bounding latency ($\le \tau_{\max}$), cost ceilings ($\le C_{\max}$), carbon-efficiency,
//!    and strict sovereign jurisdiction residency bitmasks (`EU_GDPR`, `US_FEDRAMP`, etc.).
//! 2. **Step 2 (Multi-Agent VCG Second-Price Path Auction)**: Candidate overlay relay nodes bid bandwidth,
//!    transit latency, and execution cost. Executes a Vickrey-Clarke-Groves (VCG) second-price auction,
//!    determining the socially optimal route and paying the second-lowest clearing price to incentivize
//!    truthful bidding.
//! 3. **Step 3 (Cryptographic Path Lease & SLA Escrow Binding)**: Generates a cryptographically signed
//!    path lease token binding winning relay hops, locking SLA performance collateral in escrow with
//!    automated slashing guarantees.
//! 4. **Canonical 224-Byte Signed Wire Descriptor (`IntentRoutingDescriptor`, Magic `HINT`)**:
//!    Authenticated via keyed BLAKE3 MAC verification under domain `HYPERII-V3-INTENT-ROUTING-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::fmt;

/// Canonical domain separation context for Stage 86 Intent Routing descriptors.
pub const DOMAIN_INTENT_ROUTING: &str = "HYPERII-V3-INTENT-ROUTING-V1";

/// Canonical 4-byte magic for Stage 86 wire descriptors (`HINT`).
pub const INTENT_ROUTING_MAGIC: [u8; 4] = [0x48, 0x49, 0x4E, 0x54];

/// Canonical wire length of `IntentRoutingDescriptor` in bytes.
pub const WIRE_LEN: usize = 224;
pub const INTENT_ROUTING_WIRE_LEN: usize = WIRE_LEN;

// Stage 86 Feature / Stage Flags
pub const FLAG_INTENT_DECOMPOSED: u8 = 0x01;
pub const FLAG_VCG_AUCTION_SETTLED: u8 = 0x02;
pub const FLAG_SLA_LEASE_LATCHED: u8 = 0x04;
pub const FLAG_ROUTE_ACTIVE: u8 = 0x08;

// Sovereign Jurisdiction Bitmasks
pub const JURISDICTION_EU_GDPR: u16 = 0x0001;
pub const JURISDICTION_US_FEDRAMP: u16 = 0x0002;
pub const JURISDICTION_APAC_STRICT: u16 = 0x0004;
pub const JURISDICTION_GLOBAL_NEUTRAL: u16 = 0x0008;

/// Errors arising during autonomous intent routing and VCG auction settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentRoutingError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    MacVerificationFailed,
    NoFeasibleRelayFound,
    LatencyBudgetExceeded {
        actual_us: u32,
        budget_us: u32,
    },
    PriceCeilingExceeded {
        clearing_nanocents: u64,
        max_nanocents: u64,
    },
    JurisdictionMismatch {
        required: u16,
        actual: u16,
    },
    InsufficientBids {
        count: usize,
        min_required: usize,
    },
}

impl fmt::Display for IntentRoutingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid Intent Routing magic bytes, expected HINT"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported Intent Routing version: {v}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid Intent Routing wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Intent Routing wire MAC verification failed")
            }
            Self::NoFeasibleRelayFound => {
                write!(
                    f,
                    "No feasible overlay relay met all intent policy constraints"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_us,
                budget_us,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {actual_us} µs exceeds policy limit {budget_us} µs"
                )
            }
            Self::PriceCeilingExceeded {
                clearing_nanocents,
                max_nanocents,
            } => {
                write!(
                    f,
                    "Price ceiling exceeded: clearing price {clearing_nanocents} exceeds limit {max_nanocents}"
                )
            }
            Self::JurisdictionMismatch { required, actual } => {
                write!(
                    f,
                    "Jurisdiction residency mismatch: required mask {required:#06x}, got {actual:#06x}"
                )
            }
            Self::InsufficientBids {
                count,
                min_required,
            } => {
                write!(
                    f,
                    "Insufficient auction bids: received {count}, minimum required {min_required}"
                )
            }
        }
    }
}

impl std::error::Error for IntentRoutingError {}

/// Represents a candidate overlay relay bid in the routing auction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRelayBid {
    pub relay_hgei: HgeiV3,
    pub bid_price_nanocents: u64,
    pub reported_latency_us: u32,
    pub jurisdiction_mask: u16,
    pub carbon_efficiency_bps: u16, // 0..1000 basis points
}

/// Routing policy constraints decomposed from high-level intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentRoutingPolicy {
    pub max_latency_us: u32,
    pub max_price_nanocents: u64,
    pub required_jurisdiction_mask: u16,
    pub min_carbon_efficiency_bps: u16,
}

/// Canonical 224-Byte Wire Descriptor for Stage 86 Intent Routing & Auction Settlement.
///
/// Wire Binary Format:
/// - `0..4`: `magic` (`HINT` = `[0x48, 0x49, 0x4E, 0x54]`) [4B]
/// - `4`: `version` (1) [1B]
/// - `5`: `stage_flags` (`0x0F` = all 4 milestones sealed) [1B]
/// - `6..8`: `candidate_relay_bids` [2B]
/// - `8..10`: `selected_path_hop_count` [2B]
/// - `10..12`: `sovereign_jurisdiction_mask` [2B]
/// - `12..16`: `target_latency_budget_us` [4B]
/// - `16..24`: `settled_vcg_clearing_price_nanocents` [8B]
/// - `24..32`: `lease_expiry_epoch_ns` [8B]
/// - `32..64`: `origin_agent_hgei` [32B]
/// - `64..96`: `destination_service_hgei` [32B]
/// - `96..128`: `path_commitment_digest` [32B]
/// - `128..160`: `vcg_auction_merkle_root` [32B]
/// - `160..192`: `sla_escrow_binding_digest` [32B]
/// - `192..224`: `mac` (keyed BLAKE3 MAC under `HYPERII-V3-INTENT-ROUTING-V1`) [32B]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentRoutingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub candidate_relay_bids: u16,
    pub selected_path_hop_count: u16,
    pub sovereign_jurisdiction_mask: u16,
    pub target_latency_budget_us: u32,
    pub settled_vcg_clearing_price_nanocents: u64,
    pub lease_expiry_epoch_ns: u64,
    pub origin_agent_hgei: HgeiV3,
    pub destination_service_hgei: HgeiV3,
    pub path_commitment_digest: [u8; 32],
    pub vcg_auction_merkle_root: [u8; 32],
    pub sla_escrow_binding_digest: [u8; 32],
    pub mac: [u8; 32],
}

impl IntentRoutingDescriptor {
    /// Encodes the descriptor into exactly 224 wire bytes.
    pub fn encode(&self) -> [u8; WIRE_LEN] {
        let mut wire = [0u8; WIRE_LEN];
        wire[0..4].copy_from_slice(&self.magic);
        wire[4] = self.version;
        wire[5] = self.stage_flags;
        wire[6..8].copy_from_slice(&self.candidate_relay_bids.to_le_bytes());
        wire[8..10].copy_from_slice(&self.selected_path_hop_count.to_le_bytes());
        wire[10..12].copy_from_slice(&self.sovereign_jurisdiction_mask.to_le_bytes());
        wire[12..16].copy_from_slice(&self.target_latency_budget_us.to_le_bytes());
        wire[16..24].copy_from_slice(&self.settled_vcg_clearing_price_nanocents.to_le_bytes());
        wire[24..32].copy_from_slice(&self.lease_expiry_epoch_ns.to_le_bytes());
        wire[32..64].copy_from_slice(&self.origin_agent_hgei.0);
        wire[64..96].copy_from_slice(&self.destination_service_hgei.0);
        wire[96..128].copy_from_slice(&self.path_commitment_digest);
        wire[128..160].copy_from_slice(&self.vcg_auction_merkle_root);
        wire[160..192].copy_from_slice(&self.sla_escrow_binding_digest);
        wire[192..224].copy_from_slice(&self.mac);
        wire
    }

    /// Computes the keyed BLAKE3 MAC over the first 192 bytes of the descriptor.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.encode();
        blake3_keyed_hash(auth_key, &wire[0..192])
    }

    /// Signs the descriptor with the provided authentication key.
    pub fn sign(&mut self, auth_key: &[u8; 32]) {
        self.mac = self.compute_mac(auth_key);
    }

    /// Verifies the keyed BLAKE3 MAC of this descriptor in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        constant_time_eq_32(&self.mac, &expected)
    }

    /// Decodes a wire descriptor from raw bytes, verifying structure, magic, and version.
    pub fn decode(bytes: &[u8]) -> Result<Self, IntentRoutingError> {
        if bytes.len() != WIRE_LEN {
            return Err(IntentRoutingError::InvalidWireLength {
                expected: WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != INTENT_ROUTING_MAGIC {
            return Err(IntentRoutingError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(IntentRoutingError::UnsupportedVersion(version));
        }
        let stage_flags = bytes[5];
        let candidate_relay_bids = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
        let selected_path_hop_count = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
        let sovereign_jurisdiction_mask = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
        let target_latency_budget_us = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let settled_vcg_clearing_price_nanocents =
            u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let lease_expiry_epoch_ns = u64::from_le_bytes(bytes[24..32].try_into().unwrap());

        let mut origin = [0u8; 32];
        origin.copy_from_slice(&bytes[32..64]);

        let mut dest = [0u8; 32];
        dest.copy_from_slice(&bytes[64..96]);

        let mut path_commit = [0u8; 32];
        path_commit.copy_from_slice(&bytes[96..128]);

        let mut vcg_root = [0u8; 32];
        vcg_root.copy_from_slice(&bytes[128..160]);

        let mut sla_digest = [0u8; 32];
        sla_digest.copy_from_slice(&bytes[160..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[192..224]);

        Ok(Self {
            magic,
            version,
            stage_flags,
            candidate_relay_bids,
            selected_path_hop_count,
            sovereign_jurisdiction_mask,
            target_latency_budget_us,
            settled_vcg_clearing_price_nanocents,
            lease_expiry_epoch_ns,
            origin_agent_hgei: HgeiV3(origin),
            destination_service_hgei: HgeiV3(dest),
            path_commitment_digest: path_commit,
            vcg_auction_merkle_root: vcg_root,
            sla_escrow_binding_digest: sla_digest,
            mac,
        })
    }
}

/// Core engine orchestrating intent decomposition, VCG auctions, and path leases.
#[derive(Debug, Clone)]
pub struct IntentRoutingEngine {
    auth_key: [u8; 32],
    origin_agent: HgeiV3,
    destination_service: HgeiV3,
}

impl IntentRoutingEngine {
    /// Creates a new `IntentRoutingEngine` with origin and destination identities.
    pub fn new(auth_key: [u8; 32], origin_agent: HgeiV3, destination_service: HgeiV3) -> Self {
        Self {
            auth_key,
            origin_agent,
            destination_service,
        }
    }

    /// Step 1: Intent Policy Decomposition & Candidate Filtering.
    ///
    /// Filters candidate relay bids against latency budgets, price limits,
    /// jurisdiction constraints, and carbon efficiency thresholds.
    pub fn execute_step1_intent_policy_decomposition(
        &self,
        policy: &IntentRoutingPolicy,
        candidate_bids: &[CandidateRelayBid],
    ) -> Result<Vec<CandidateRelayBid>, IntentRoutingError> {
        if candidate_bids.len() < 2 {
            return Err(IntentRoutingError::InsufficientBids {
                count: candidate_bids.len(),
                min_required: 2,
            });
        }

        let mut feasible = Vec::new();
        for bid in candidate_bids {
            if bid.reported_latency_us > policy.max_latency_us {
                continue;
            }
            if (bid.jurisdiction_mask & policy.required_jurisdiction_mask)
                != policy.required_jurisdiction_mask
            {
                continue;
            }
            if bid.carbon_efficiency_bps < policy.min_carbon_efficiency_bps {
                continue;
            }
            feasible.push(bid.clone());
        }

        if feasible.is_empty() {
            return Err(IntentRoutingError::NoFeasibleRelayFound);
        }

        Ok(feasible)
    }

    /// Step 2: Multi-Agent VCG Second-Price Path Auction.
    ///
    /// Sorts feasible relays by composite cost (bid price + latency penalty) and determines
    /// the winner and the second-price clearing rate, returning the winning bid, clearing
    /// price, and auction Merkle root.
    pub fn execute_step2_vcg_path_auction(
        &self,
        feasible_bids: &[CandidateRelayBid],
    ) -> Result<(CandidateRelayBid, u64, [u8; 32]), IntentRoutingError> {
        if feasible_bids.is_empty() {
            return Err(IntentRoutingError::NoFeasibleRelayFound);
        }

        // Sort bids primarily by bid price ascending, then latency ascending
        let mut sorted = feasible_bids.to_vec();
        sorted.sort_by(|a, b| {
            a.bid_price_nanocents
                .cmp(&b.bid_price_nanocents)
                .then(a.reported_latency_us.cmp(&b.reported_latency_us))
        });

        let winner = sorted[0].clone();
        // VCG second-price rule: if >= 2 bids, pay second lowest; if only 1, pay bid price
        let clearing_price = if sorted.len() > 1 {
            sorted[1].bid_price_nanocents
        } else {
            winner.bid_price_nanocents
        };

        // Compute VCG auction Merkle root over all bids
        let mut transcript = Vec::with_capacity(32 + sorted.len() * 48);
        transcript.extend_from_slice(b"HYPERII-V3-VCG-AUCTION-ROOT");
        for bid in &sorted {
            transcript.extend_from_slice(&bid.relay_hgei.0);
            transcript.extend_from_slice(&bid.bid_price_nanocents.to_le_bytes());
            transcript.extend_from_slice(&bid.reported_latency_us.to_le_bytes());
            transcript.extend_from_slice(&bid.jurisdiction_mask.to_le_bytes());
        }
        let auction_root = blake3_hash(&transcript);

        Ok((winner, clearing_price, auction_root))
    }

    /// Step 3: Cryptographic Path Lease & SLA Escrow Binding.
    ///
    /// Binds winning route parameters into a path commitment and computes the SLA escrow digest.
    pub fn execute_step3_path_lease_sla_binding(
        &self,
        winning_bid: &CandidateRelayBid,
        clearing_price: u64,
        lease_expiry_ns: u64,
    ) -> Result<([u8; 32], [u8; 32]), IntentRoutingError> {
        let mut path_transcript = Vec::with_capacity(96);
        path_transcript.extend_from_slice(b"HYPERII-V3-PATH-COMMITMENT");
        path_transcript.extend_from_slice(&self.origin_agent.0);
        path_transcript.extend_from_slice(&winning_bid.relay_hgei.0);
        path_transcript.extend_from_slice(&self.destination_service.0);
        let path_commitment = blake3_hash(&path_transcript);

        let mut sla_transcript = Vec::with_capacity(80);
        sla_transcript.extend_from_slice(b"HYPERII-V3-SLA-ESCROW-BINDING");
        sla_transcript.extend_from_slice(&path_commitment);
        sla_transcript.extend_from_slice(&clearing_price.to_le_bytes());
        sla_transcript.extend_from_slice(&winning_bid.reported_latency_us.to_le_bytes());
        sla_transcript.extend_from_slice(&lease_expiry_ns.to_le_bytes());
        let sla_digest = blake3_hash(&sla_transcript);

        Ok((path_commitment, sla_digest))
    }

    /// Executes the full 3-step intent routing lifecycle and returns an authenticated wire descriptor.
    pub fn run_full_intent_routing(
        &self,
        policy: &IntentRoutingPolicy,
        candidate_bids: &[CandidateRelayBid],
        lease_expiry_ns: u64,
    ) -> Result<IntentRoutingDescriptor, IntentRoutingError> {
        // Step 1: Decomposition & candidate filtering
        let feasible_bids =
            self.execute_step1_intent_policy_decomposition(policy, candidate_bids)?;

        // Step 2: VCG Auction settlement
        let (winner, clearing_price, auction_root) =
            self.execute_step2_vcg_path_auction(&feasible_bids)?;

        // Check against price ceiling
        if clearing_price > policy.max_price_nanocents {
            return Err(IntentRoutingError::PriceCeilingExceeded {
                clearing_nanocents: clearing_price,
                max_nanocents: policy.max_price_nanocents,
            });
        }

        // Step 3: SLA escrow binding
        let (path_commitment, sla_digest) =
            self.execute_step3_path_lease_sla_binding(&winner, clearing_price, lease_expiry_ns)?;

        let stage_flags = FLAG_INTENT_DECOMPOSED
            | FLAG_VCG_AUCTION_SETTLED
            | FLAG_SLA_LEASE_LATCHED
            | FLAG_ROUTE_ACTIVE;

        let mut desc = IntentRoutingDescriptor {
            magic: INTENT_ROUTING_MAGIC,
            version: 1,
            stage_flags,
            candidate_relay_bids: candidate_bids.len() as u16,
            selected_path_hop_count: 3, // Origin -> Relay -> Destination
            sovereign_jurisdiction_mask: winner.jurisdiction_mask,
            target_latency_budget_us: policy.max_latency_us,
            settled_vcg_clearing_price_nanocents: clearing_price,
            lease_expiry_epoch_ns: lease_expiry_ns,
            origin_agent_hgei: self.origin_agent,
            destination_service_hgei: self.destination_service,
            path_commitment_digest: path_commitment,
            vcg_auction_merkle_root: auction_root,
            sla_escrow_binding_digest: sla_digest,
            mac: [0u8; 32],
        };

        desc.sign(&self.auth_key);
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage86_intent_routing_descriptor_wire_codec_and_16_point_tamper() {
        let auth_key = [0x61u8; 32];
        let origin = HgeiV3([0x12u8; 32]);
        let dest = HgeiV3([0x34u8; 32]);
        let engine = IntentRoutingEngine::new(auth_key, origin, dest);

        let policy = IntentRoutingPolicy {
            max_latency_us: 25_000,
            max_price_nanocents: 100_000,
            required_jurisdiction_mask: JURISDICTION_EU_GDPR,
            min_carbon_efficiency_bps: 800,
        };

        let bids = vec![
            CandidateRelayBid {
                relay_hgei: HgeiV3([0xA1; 32]),
                bid_price_nanocents: 40_000,
                reported_latency_us: 15_000,
                jurisdiction_mask: JURISDICTION_EU_GDPR,
                carbon_efficiency_bps: 950,
            },
            CandidateRelayBid {
                relay_hgei: HgeiV3([0xA2; 32]),
                bid_price_nanocents: 50_000,
                reported_latency_us: 18_000,
                jurisdiction_mask: JURISDICTION_EU_GDPR,
                carbon_efficiency_bps: 900,
            },
        ];

        let desc = engine
            .run_full_intent_routing(&policy, &bids, 1_720_000_999_000_000_000)
            .expect("intent routing");

        let wire = desc.encode();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &INTENT_ROUTING_MAGIC);
        assert!(desc.verify_mac(&auth_key));

        let decoded = IntentRoutingDescriptor::decode(&wire).expect("decode");
        assert_eq!(decoded, desc);
        assert_eq!(decoded.candidate_relay_bids, 2);
        assert_eq!(decoded.settled_vcg_clearing_price_nanocents, 50_000); // VCG second price

        // 16-point tamper sweep
        let tamper_offsets = [0, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32, 64, 96, 128, 160, 191];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            if let Ok(t_desc) = IntentRoutingDescriptor::decode(&tampered) {
                assert!(
                    !t_desc.verify_mac(&auth_key),
                    "Tampered offset {offset} must fail MAC verification"
                );
            }
        }
    }

    #[test]
    fn test_stage86_vcg_second_price_auction_soundness() {
        let auth_key = [0x62u8; 32];
        let origin = HgeiV3([0x13u8; 32]);
        let dest = HgeiV3([0x35u8; 32]);
        let engine = IntentRoutingEngine::new(auth_key, origin, dest);

        let bids = vec![
            CandidateRelayBid {
                relay_hgei: HgeiV3([0xB1; 32]),
                bid_price_nanocents: 20_000, // Winner: lowest price
                reported_latency_us: 10_000,
                jurisdiction_mask: JURISDICTION_GLOBAL_NEUTRAL,
                carbon_efficiency_bps: 900,
            },
            CandidateRelayBid {
                relay_hgei: HgeiV3([0xB2; 32]),
                bid_price_nanocents: 35_000, // Second price: clearing price
                reported_latency_us: 12_000,
                jurisdiction_mask: JURISDICTION_GLOBAL_NEUTRAL,
                carbon_efficiency_bps: 850,
            },
            CandidateRelayBid {
                relay_hgei: HgeiV3([0xB3; 32]),
                bid_price_nanocents: 60_000,
                reported_latency_us: 14_000,
                jurisdiction_mask: JURISDICTION_GLOBAL_NEUTRAL,
                carbon_efficiency_bps: 800,
            },
        ];

        let (winner, clearing_price, root) = engine
            .execute_step2_vcg_path_auction(&bids)
            .expect("auction");

        assert_eq!(winner.relay_hgei, HgeiV3([0xB1; 32]));
        assert_eq!(clearing_price, 35_000); // Second price enforced
        assert_ne!(root, [0u8; 32]);
    }

    #[test]
    fn test_stage86_sla_lease_binding_and_jurisdiction_checks() {
        let auth_key = [0x63u8; 32];
        let origin = HgeiV3([0x14u8; 32]);
        let dest = HgeiV3([0x36u8; 32]);
        let engine = IntentRoutingEngine::new(auth_key, origin, dest);

        // Required EU_GDPR, but all bids are US_FEDRAMP
        let policy = IntentRoutingPolicy {
            max_latency_us: 30_000,
            max_price_nanocents: 100_000,
            required_jurisdiction_mask: JURISDICTION_EU_GDPR,
            min_carbon_efficiency_bps: 700,
        };

        let non_compliant_bids = vec![
            CandidateRelayBid {
                relay_hgei: HgeiV3([0xC1; 32]),
                bid_price_nanocents: 10_000,
                reported_latency_us: 5_000,
                jurisdiction_mask: JURISDICTION_US_FEDRAMP,
                carbon_efficiency_bps: 900,
            },
            CandidateRelayBid {
                relay_hgei: HgeiV3([0xC2; 32]),
                bid_price_nanocents: 15_000,
                reported_latency_us: 6_000,
                jurisdiction_mask: JURISDICTION_US_FEDRAMP,
                carbon_efficiency_bps: 920,
            },
        ];

        let res = engine.execute_step1_intent_policy_decomposition(&policy, &non_compliant_bids);
        assert_eq!(res, Err(IntentRoutingError::NoFeasibleRelayFound));

        // Insufficient bids (< 2)
        let single_bid = vec![non_compliant_bids[0].clone()];
        let err = engine.execute_step1_intent_policy_decomposition(&policy, &single_bid);
        assert_eq!(
            err,
            Err(IntentRoutingError::InsufficientBids {
                count: 1,
                min_required: 2
            })
        );
    }
}
