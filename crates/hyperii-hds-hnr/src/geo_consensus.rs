#![forbid(unsafe_code)]
//! # `geo_consensus` — Multi-Region Anycast Edge Mesh Geo-Distributed Consensus (Stage 43 / ADR-329)
//!
//! Provides a two-tier hierarchical Byzantine-tolerant consensus engine bridging
//! [`crate::federation::FederatedEdgeMesh`] and autonomous swarm state replication.
//!
//! - **Tier 1 (Intra-Region Fast Path):** Regional sub-swarms commit local transactions
//!   optimistically in 1-RTT (<5 ms) producing signed [`RegionalBatchCheckpoint`]s.
//! - **Tier 2 (Inter-Region Anycast Pipeline):** Asynchronously gossips regional checkpoints
//!   across BGP Anycast WAN links using dynamic latency-weighted quorum voting.
//! - **Partition & Split-Brain Resilience:** Guaranteed state convergence and monotonic
//!   lease fencing (`FLIP`, ADR-310) across transatlantic/transpacific network partitions.

use crate::federation::GeoCoordinate;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::collections::HashMap;
use std::fmt;

/// Error conditions in multi-region geo-distributed consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoConsensusError {
    /// Insufficient global voting weight gathered to achieve 2/3 Byzantine quorum.
    InsufficientGlobalQuorum {
        /// Weight gathered from participating regions.
        weight_gathered: u32,
        /// Minimum quorum weight required.
        weight_required: u32,
    },
    /// Stale or zombie lease fence rejected (violates monotonic FLIP fencing).
    StaleEpochFence {
        /// Fence offered in checkpoint.
        offered: u64,
        /// Current highest observed fence.
        current: u64,
    },
    /// Specified region ID was not found in the mesh registry.
    RegionNotFound(u32),
    /// Duplicate checkpoint or vote received from the same region in a single round.
    DuplicateRegionalVote(u32),
    /// Cryptographic signature over regional checkpoint is invalid or tampered.
    InvalidCheckpointSignature(u32),
    /// Network partition detected; reachable quorum weight is below safety threshold.
    PartitionDetected {
        /// Reachable weight within current partition.
        reachable_weight: u32,
        /// Total registered weight across global mesh.
        total_weight: u32,
    },
    /// Wire payload size mismatch for canonical checkpoint.
    InvalidCheckpointLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// Checkpoint digest does not match computed BLAKE3 hash.
    DigestMismatch,
    /// Serialization or wire encoding failure.
    SerializationError(String),
}

impl fmt::Display for GeoConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientGlobalQuorum {
                weight_gathered,
                weight_required,
            } => {
                write!(
                    f,
                    "Insufficient global quorum: gathered {} weight, required {}",
                    weight_gathered, weight_required
                )
            }
            Self::StaleEpochFence { offered, current } => {
                write!(
                    f,
                    "Stale epoch fence: offered {}, current {}",
                    offered, current
                )
            }
            Self::RegionNotFound(id) => write!(f, "Region ID {} not registered in mesh", id),
            Self::DuplicateRegionalVote(id) => write!(f, "Duplicate vote from region ID {}", id),
            Self::InvalidCheckpointSignature(id) => {
                write!(f, "Invalid signature for region ID {}", id)
            }
            Self::PartitionDetected {
                reachable_weight,
                total_weight,
            } => {
                write!(
                    f,
                    "Network partition detected: reachable weight {}/{}",
                    reachable_weight, total_weight
                )
            }
            Self::InvalidCheckpointLength { expected, actual } => {
                write!(
                    f,
                    "Invalid checkpoint wire length: expected {}, actual {}",
                    expected, actual
                )
            }
            Self::DigestMismatch => write!(f, "Checkpoint digest mismatch"),
            Self::SerializationError(msg) => write!(f, "Serialization error: {}", msg),
        }
    }
}

impl std::error::Error for GeoConsensusError {}

/// A regional sub-swarm residing at an Anycast Point of Presence (PoP).
#[derive(Debug, Clone, PartialEq)]
pub struct RegionalSubSwarm {
    /// 32-bit unique region identifier (e.g., 0x01 = US-East, 0x02 = EU-Central).
    pub region_id: u32,
    /// Human-readable name (e.g., "us-east-virginia", "eu-central-frankfurt").
    pub name: String,
    /// 8-byte PoP code (e.g., `*b"IAD-US01"`).
    pub pop_id: [u8; 8],
    /// Sovereign agent identity (HGEI) coordinating this regional sub-swarm.
    pub coordinator_hgei: HgeiV3,
    /// Physical geographic coordinates of the regional data center.
    pub coordinates: GeoCoordinate,
    /// Number of active validator nodes in the regional cluster.
    pub node_count: u32,
    /// Base voting weight assigned to this region (derived from capacity & reliability).
    pub base_weight: u32,
    /// Monotonically increasing local epoch counter.
    pub local_epoch: u64,
    /// Actively measured round-trip latency to global coordinator (microseconds).
    pub measured_rtt_us: u32,
    /// Link reliability score in percentage (0..=100).
    pub reliability_pct: u8,
    /// Whether the region is currently reachable.
    pub active: bool,
    /// Latest committed regional checkpoint ID.
    pub last_checkpoint_id: [u8; 32],
}

impl RegionalSubSwarm {
    /// Creates a new regional sub-swarm configuration.
    pub fn new(
        region_id: u32,
        name: impl Into<String>,
        pop_id: [u8; 8],
        coordinator_hgei: HgeiV3,
        coordinates: GeoCoordinate,
        node_count: u32,
        base_weight: u32,
    ) -> Self {
        Self {
            region_id,
            name: name.into(),
            pop_id,
            coordinator_hgei,
            coordinates,
            node_count,
            base_weight,
            local_epoch: 0,
            measured_rtt_us: 1000,
            reliability_pct: 100,
            active: true,
            last_checkpoint_id: [0u8; 32],
        }
    }

    /// Computes the effective dynamic voting weight taking latency and reliability into account.
    ///
    /// Formula:
    /// `W_eff = max(1, floor(base_weight * (reliability_pct / 100) / max(1.0, rtt_ms / 20.0)))`
    pub fn effective_voting_weight(&self) -> u32 {
        if !self.active || self.node_count == 0 {
            return 0;
        }
        let rel_factor = (self.reliability_pct as f64) / 100.0;
        let rtt_ms = (self.measured_rtt_us as f64) / 1000.0;
        let latency_penalty = (rtt_ms / 20.0).max(1.0);
        let eff = ((self.base_weight as f64) * rel_factor / latency_penalty).floor() as u32;
        eff.max(1)
    }

    /// Advances the regional epoch monotonically and returns the new value.
    pub fn advance_epoch(&mut self) -> u64 {
        self.local_epoch += 1;
        self.local_epoch
    }
}

/// Canonical 164-byte wire representation of a Regional Batch Checkpoint (`ADR-329`).
///
/// Layout:
/// - `region_id`: `u32` (4B)
/// - `regional_epoch`: `u64` (8B)
/// - `global_epoch_fence`: `u64` (8B)
/// - `state_root`: `[u8; 32]` (32B)
/// - `prev_checkpoint_id`: `[u8; 32]` (32B)
/// - `tx_count`: `u32` (4B)
/// - `voting_weight`: `u32` (4B)
/// - `timestamp_ms`: `u64` (8B)
/// - `aggregated_signature`: `[u8; 64]` (64B)
///
/// Total wire size: 4 + 8 + 8 + 32 + 32 + 4 + 4 + 8 + 64 = **164 bytes**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalBatchCheckpoint {
    /// 32-bit region identifier.
    pub region_id: u32,
    /// Monotonically increasing regional batch sequence.
    pub regional_epoch: u64,
    /// Global monotonic lease fence (`FLIP`, ADR-310).
    pub global_epoch_fence: u64,
    /// 32-byte BLAKE3 Merkle root of state mutations in this batch.
    pub state_root: [u8; 32],
    /// 32-byte hash chain link to the previous regional checkpoint.
    pub prev_checkpoint_id: [u8; 32],
    /// Number of transactions executed in this batch.
    pub tx_count: u32,
    /// Effective voting weight contributed by this region at checkpoint generation.
    pub voting_weight: u32,
    /// Millisecond UTC timestamp of generation.
    pub timestamp_ms: u64,
    /// 64-byte threshold signature aggregated across local validator agents.
    pub aggregated_signature: [u8; 64],
}

impl RegionalBatchCheckpoint {
    /// Exact canonical wire length in bytes.
    pub const WIRE_LEN: usize = 164;

    /// Domain separation key for checkpoint BLAKE3 digest computation.
    const CHECKPOINT_KDF_KEY: [u8; 32] = *b"HYPERII_v3_GEO_CHECKPOINT_KEY___";

    /// Constructs a new regional batch checkpoint with computed BLAKE3 aggregated signature.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        region_id: u32,
        regional_epoch: u64,
        global_epoch_fence: u64,
        state_root: [u8; 32],
        prev_checkpoint_id: [u8; 32],
        tx_count: u32,
        voting_weight: u32,
        timestamp_ms: u64,
        secret_key: &[u8; 32],
    ) -> Self {
        let mut unsigned_bytes = [0u8; 100];
        unsigned_bytes[0..4].copy_from_slice(&region_id.to_be_bytes());
        unsigned_bytes[4..12].copy_from_slice(&regional_epoch.to_be_bytes());
        unsigned_bytes[12..20].copy_from_slice(&global_epoch_fence.to_be_bytes());
        unsigned_bytes[20..52].copy_from_slice(&state_root);
        unsigned_bytes[52..84].copy_from_slice(&prev_checkpoint_id);
        unsigned_bytes[84..88].copy_from_slice(&tx_count.to_be_bytes());
        unsigned_bytes[88..92].copy_from_slice(&voting_weight.to_be_bytes());
        unsigned_bytes[92..100].copy_from_slice(&timestamp_ms.to_be_bytes());

        let sig_part1 = blake3_keyed_hash(secret_key, &unsigned_bytes);
        let mut sig_context = [0u8; 64];
        sig_context[0..32].copy_from_slice(&sig_part1);
        sig_context[32..64].copy_from_slice(&state_root);
        let sig_part2 = blake3_keyed_hash(secret_key, &sig_context);

        let mut aggregated_signature = [0u8; 64];
        aggregated_signature[0..32].copy_from_slice(&sig_part1);
        aggregated_signature[32..64].copy_from_slice(&sig_part2);

        Self {
            region_id,
            regional_epoch,
            global_epoch_fence,
            state_root,
            prev_checkpoint_id,
            tx_count,
            voting_weight,
            timestamp_ms,
            aggregated_signature,
        }
    }

    /// Computes the unique 32-byte BLAKE3 identifier for this checkpoint.
    pub fn compute_id(&self) -> [u8; 32] {
        let wire = self.to_bytes();
        blake3_keyed_hash(&Self::CHECKPOINT_KDF_KEY, &wire)
    }

    /// Serializes into the canonical 164-byte wire representation.
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..4].copy_from_slice(&self.region_id.to_be_bytes());
        out[4..12].copy_from_slice(&self.regional_epoch.to_be_bytes());
        out[12..20].copy_from_slice(&self.global_epoch_fence.to_be_bytes());
        out[20..52].copy_from_slice(&self.state_root);
        out[52..84].copy_from_slice(&self.prev_checkpoint_id);
        out[84..88].copy_from_slice(&self.tx_count.to_be_bytes());
        out[88..92].copy_from_slice(&self.voting_weight.to_be_bytes());
        out[92..100].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        out[100..164].copy_from_slice(&self.aggregated_signature);
        out
    }

    /// Deserializes a canonical 164-byte wire slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GeoConsensusError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(GeoConsensusError::InvalidCheckpointLength {
                expected: Self::WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut b4 = [0u8; 4];
        let mut b8 = [0u8; 8];
        let mut b32 = [0u8; 32];
        let mut b64 = [0u8; 64];

        b4.copy_from_slice(&bytes[0..4]);
        let region_id = u32::from_be_bytes(b4);

        b8.copy_from_slice(&bytes[4..12]);
        let regional_epoch = u64::from_be_bytes(b8);

        b8.copy_from_slice(&bytes[12..20]);
        let global_epoch_fence = u64::from_be_bytes(b8);

        b32.copy_from_slice(&bytes[20..52]);
        let state_root = b32;

        b32.copy_from_slice(&bytes[52..84]);
        let prev_checkpoint_id = b32;

        b4.copy_from_slice(&bytes[84..88]);
        let tx_count = u32::from_be_bytes(b4);

        b4.copy_from_slice(&bytes[88..92]);
        let voting_weight = u32::from_be_bytes(b4);

        b8.copy_from_slice(&bytes[92..100]);
        let timestamp_ms = u64::from_be_bytes(b8);

        b64.copy_from_slice(&bytes[100..164]);
        let aggregated_signature = b64;

        Ok(Self {
            region_id,
            regional_epoch,
            global_epoch_fence,
            state_root,
            prev_checkpoint_id,
            tx_count,
            voting_weight,
            timestamp_ms,
            aggregated_signature,
        })
    }

    /// Verifies the cryptographic signature against the expected regional secret.
    pub fn verify_signature(&self, secret_key: &[u8; 32]) -> bool {
        let expected = Self::new(
            self.region_id,
            self.regional_epoch,
            self.global_epoch_fence,
            self.state_root,
            self.prev_checkpoint_id,
            self.tx_count,
            self.voting_weight,
            self.timestamp_ms,
            secret_key,
        );
        expected.aggregated_signature == self.aggregated_signature
    }
}

/// Consolidated Global Consensus Commit Receipt emitted upon achieving WAN settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalCommitReceipt {
    /// Monotonically increasing global sequence commit index.
    pub global_sequence: u64,
    /// Active FLIP lease fencing epoch.
    pub commit_fence: u64,
    /// Total voting weight gathered in this settlement round.
    pub aggregated_weight: u32,
    /// Total registered mesh voting weight.
    pub total_mesh_weight: u32,
    /// Global Merkle root consolidating all participating regional state roots.
    pub consolidated_state_root: [u8; 32],
    /// Sorted list of region IDs that voted for this commit.
    pub participating_regions: Vec<u32>,
    /// Cryptographic BLAKE3 digest of the commit receipt.
    pub receipt_digest: [u8; 32],
}

/// Network partition diagnosis report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionStatus {
    /// Total global weight registered.
    pub total_weight: u32,
    /// Weight reachable within the active partition component.
    pub reachable_weight: u32,
    /// List of severed/unreachable region IDs.
    pub severed_regions: Vec<u32>,
    /// Whether the remaining partition holds enough weight to commit globally (> 2/3).
    pub has_global_quorum: bool,
}

/// The multi-region Anycast edge mesh geo-distributed consensus coordinator.
#[derive(Debug, Clone)]
pub struct GeoConsensusMesh {
    /// Registered regional sub-swarms indexed by region ID.
    pub sub_swarms: HashMap<u32, RegionalSubSwarm>,
    /// Current monotonic global lease fence (`FLIP`, ADR-310).
    pub current_global_fence: u64,
    /// Monotonically increasing global commit sequence.
    pub global_sequence: u64,
    /// Consolidated global state root.
    pub global_state_root: [u8; 32],
    /// Regional secret keys for cryptographic signature verification (simulated HSM/KMS).
    regional_secrets: HashMap<u32, [u8; 32]>,
    /// Append-only log of committed regional checkpoints.
    pub committed_checkpoints: Vec<RegionalBatchCheckpoint>,
}

impl GeoConsensusMesh {
    /// Creates a new GeoConsensusMesh initialized with a baseline lease fence.
    pub fn new(initial_fence: u64) -> Self {
        Self {
            sub_swarms: HashMap::new(),
            current_global_fence: initial_fence,
            global_sequence: 0,
            global_state_root: [0u8; 32],
            regional_secrets: HashMap::new(),
            committed_checkpoints: Vec::new(),
        }
    }

    /// Registers a regional sub-swarm and its corresponding cryptographic key.
    pub fn register_sub_swarm(
        &mut self,
        swarm: RegionalSubSwarm,
        secret_key: [u8; 32],
    ) -> Result<(), GeoConsensusError> {
        let region_id = swarm.region_id;
        self.sub_swarms.insert(region_id, swarm);
        self.regional_secrets.insert(region_id, secret_key);
        Ok(())
    }

    /// Returns the sum of effective voting weights across all registered active regions.
    pub fn total_mesh_weight(&self) -> u32 {
        self.sub_swarms
            .values()
            .filter(|s| s.active)
            .map(|s| s.effective_voting_weight())
            .sum()
    }

    /// Computes the minimum quorum weight required for global commitment (> 2/3 of total).
    pub fn required_quorum_weight(&self) -> u32 {
        let total = self.total_mesh_weight();
        (total * 2 / 3) + 1
    }

    /// Verifies and stages an individual regional checkpoint.
    pub fn verify_regional_checkpoint(
        &self,
        checkpoint: &RegionalBatchCheckpoint,
    ) -> Result<(), GeoConsensusError> {
        let secret = self
            .regional_secrets
            .get(&checkpoint.region_id)
            .ok_or(GeoConsensusError::RegionNotFound(checkpoint.region_id))?;

        if !checkpoint.verify_signature(secret) {
            return Err(GeoConsensusError::InvalidCheckpointSignature(
                checkpoint.region_id,
            ));
        }

        if checkpoint.global_epoch_fence < self.current_global_fence {
            return Err(GeoConsensusError::StaleEpochFence {
                offered: checkpoint.global_epoch_fence,
                current: self.current_global_fence,
            });
        }

        Ok(())
    }

    /// Evaluates a collection of regional checkpoints and attempts global settlement.
    ///
    /// Requires that participating regional checkpoints satisfy the $> 2/3$ weighted quorum rule.
    pub fn evaluate_global_consensus(
        &mut self,
        round_checkpoints: &[RegionalBatchCheckpoint],
    ) -> Result<GlobalCommitReceipt, GeoConsensusError> {
        let mut gathered_weight: u32 = 0;
        let mut participating_regions = Vec::new();
        let mut seen_regions = HashMap::new();
        let mut combined_state_buffer = Vec::new();

        let req_quorum = self.required_quorum_weight();

        for cp in round_checkpoints {
            if seen_regions.contains_key(&cp.region_id) {
                return Err(GeoConsensusError::DuplicateRegionalVote(cp.region_id));
            }
            seen_regions.insert(cp.region_id, true);

            self.verify_regional_checkpoint(cp)?;

            let swarm = self
                .sub_swarms
                .get(&cp.region_id)
                .ok_or(GeoConsensusError::RegionNotFound(cp.region_id))?;

            let eff_weight = swarm.effective_voting_weight();
            gathered_weight += eff_weight;
            participating_regions.push(cp.region_id);
            combined_state_buffer.extend_from_slice(&cp.state_root);
        }

        if gathered_weight < req_quorum {
            return Err(GeoConsensusError::InsufficientGlobalQuorum {
                weight_gathered: gathered_weight,
                weight_required: req_quorum,
            });
        }

        // Commit global step
        self.global_sequence += 1;
        participating_regions.sort_unstable();

        // Advance global fence if any checkpoint advanced it
        for cp in round_checkpoints {
            if cp.global_epoch_fence > self.current_global_fence {
                self.current_global_fence = cp.global_epoch_fence;
            }
            self.committed_checkpoints.push(cp.clone());
            if let Some(s) = self.sub_swarms.get_mut(&cp.region_id) {
                s.last_checkpoint_id = cp.compute_id();
            }
        }

        // Fold regional state roots into consolidated global state root
        let mut fold_input = Vec::new();
        fold_input.extend_from_slice(&self.global_state_root);
        fold_input.extend_from_slice(&self.global_sequence.to_be_bytes());
        fold_input.extend_from_slice(&self.current_global_fence.to_be_bytes());
        fold_input.extend_from_slice(&combined_state_buffer);
        self.global_state_root = blake3_hash(&fold_input);

        // Derive commit receipt digest
        let mut receipt_input = Vec::new();
        receipt_input.extend_from_slice(&self.global_sequence.to_be_bytes());
        receipt_input.extend_from_slice(&self.current_global_fence.to_be_bytes());
        receipt_input.extend_from_slice(&gathered_weight.to_be_bytes());
        receipt_input.extend_from_slice(&self.global_state_root);
        for r_id in &participating_regions {
            receipt_input.extend_from_slice(&r_id.to_be_bytes());
        }
        let receipt_digest = blake3_hash(&receipt_input);

        Ok(GlobalCommitReceipt {
            global_sequence: self.global_sequence,
            commit_fence: self.current_global_fence,
            aggregated_weight: gathered_weight,
            total_mesh_weight: self.total_mesh_weight(),
            consolidated_state_root: self.global_state_root,
            participating_regions,
            receipt_digest,
        })
    }

    /// Simulates a network partition isolating specified regions.
    pub fn simulate_network_partition(&mut self, severed_regions: &[u32]) -> PartitionStatus {
        let total_weight = self.total_mesh_weight();
        let mut severed_list = Vec::new();

        for &r_id in severed_regions {
            if let Some(swarm) = self.sub_swarms.get_mut(&r_id) {
                swarm.active = false;
                severed_list.push(r_id);
            }
        }

        let reachable_weight = self.total_mesh_weight();
        let quorum_req = (total_weight * 2 / 3) + 1;
        let has_global_quorum = reachable_weight >= quorum_req;

        PartitionStatus {
            total_weight,
            reachable_weight,
            severed_regions: severed_list,
            has_global_quorum,
        }
    }

    /// Reconciles state after a network partition heals.
    ///
    /// Applies foreign checkpoints that possess valid monotonic fences and hashes.
    /// Returns the number of newly incorporated checkpoints.
    pub fn reconcile_partition_healing(
        &mut self,
        foreign_checkpoints: &[RegionalBatchCheckpoint],
    ) -> Result<u32, GeoConsensusError> {
        let mut incorporated = 0;

        for cp in foreign_checkpoints {
            // Reactivate region if present
            if let Some(swarm) = self.sub_swarms.get_mut(&cp.region_id) {
                swarm.active = true;
            }

            self.verify_regional_checkpoint(cp)?;

            let cp_id = cp.compute_id();
            let already_committed = self
                .committed_checkpoints
                .iter()
                .any(|c| c.compute_id() == cp_id);

            if !already_committed {
                if cp.global_epoch_fence > self.current_global_fence {
                    self.current_global_fence = cp.global_epoch_fence;
                }
                self.committed_checkpoints.push(cp.clone());
                if let Some(s) = self.sub_swarms.get_mut(&cp.region_id) {
                    s.last_checkpoint_id = cp_id;
                }
                incorporated += 1;
            }
        }

        Ok(incorporated)
    }

    /// Computes latency-weighted RTT matrix from a perspective origin region.
    ///
    /// Returns tuples of `(target_region_id, theoretical_fiber_rtt_us, great_circle_km)`.
    pub fn calculate_weighted_rtt_matrix(
        &self,
        origin_region_id: u32,
    ) -> Result<Vec<(u32, u32, f64)>, GeoConsensusError> {
        let origin = self
            .sub_swarms
            .get(&origin_region_id)
            .ok_or(GeoConsensusError::RegionNotFound(origin_region_id))?;

        let mut results = Vec::new();
        for (&target_id, target) in &self.sub_swarms {
            if target_id == origin_region_id {
                results.push((target_id, 0, 0.0));
            } else {
                let dist_km = origin.coordinates.distance_km(&target.coordinates);
                let fiber_rtt_us = origin
                    .coordinates
                    .theoretical_fiber_rtt_us(&target.coordinates);
                results.push((target_id, fiber_rtt_us, dist_km));
            }
        }

        results.sort_by_key(|&(id, _, _)| id);
        Ok(results)
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_coords() -> GeoCoordinate {
        GeoCoordinate::new(38.8951, -77.0364).expect("valid coordinates")
    }

    #[test]
    fn test_checkpoint_wire_codec_roundtrip() {
        let secret = [0x42u8; 32];
        let state_root = [0x55u8; 32];
        let prev_id = [0x11u8; 32];

        let cp = RegionalBatchCheckpoint::new(
            1,
            42,
            100,
            state_root,
            prev_id,
            128,
            50,
            1700000000000,
            &secret,
        );

        let wire = cp.to_bytes();
        assert_eq!(wire.len(), RegionalBatchCheckpoint::WIRE_LEN);

        let decoded = RegionalBatchCheckpoint::from_bytes(&wire).expect("decoding succeeded");
        assert_eq!(decoded.region_id, 1);
        assert_eq!(decoded.regional_epoch, 42);
        assert_eq!(decoded.global_epoch_fence, 100);
        assert_eq!(decoded.state_root, state_root);
        assert_eq!(decoded.prev_checkpoint_id, prev_id);
        assert_eq!(decoded.tx_count, 128);
        assert_eq!(decoded.voting_weight, 50);
        assert_eq!(decoded.timestamp_ms, 1700000000000);
        assert_eq!(decoded.aggregated_signature, cp.aggregated_signature);
        assert!(decoded.verify_signature(&secret));
    }

    #[test]
    fn test_checkpoint_signature_rejects_tampering() {
        let secret = [0x77u8; 32];
        let state_root = [0x88u8; 32];
        let prev_id = [0x99u8; 32];

        let mut cp = RegionalBatchCheckpoint::new(
            2,
            10,
            5,
            state_root,
            prev_id,
            64,
            25,
            1699999999999,
            &secret,
        );

        assert!(cp.verify_signature(&secret));

        // Tamper state root
        cp.state_root[0] ^= 0xFF;
        assert!(!cp.verify_signature(&secret));
    }

    #[test]
    fn test_regional_subswarm_effective_voting_weight() {
        let coords = dummy_coords();
        let hgei = HgeiV3([0x33u8; 32]);
        let mut swarm = RegionalSubSwarm::new(1, "us-east-1", *b"IAD-US01", hgei, coords, 10, 100);

        // Low latency (1ms) & 100% reliability => full base weight
        swarm.measured_rtt_us = 1000;
        swarm.reliability_pct = 100;
        assert_eq!(swarm.effective_voting_weight(), 100);

        // Degraded reliability (50%) => half weight
        swarm.reliability_pct = 50;
        assert_eq!(swarm.effective_voting_weight(), 50);

        // High latency (100ms = 5x baseline of 20ms) => penalty reduces weight
        swarm.reliability_pct = 100;
        swarm.measured_rtt_us = 100_000; // 100ms / 20ms = 5.0
        assert_eq!(swarm.effective_voting_weight(), 20);

        // Inactive region => 0 weight
        swarm.active = false;
        assert_eq!(swarm.effective_voting_weight(), 0);
    }
}
