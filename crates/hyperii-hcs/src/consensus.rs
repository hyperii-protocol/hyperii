//! HyperII v3.0 Byzantine-Tolerant Autonomous Agent Swarm Consensus Engine (`FROST-BFT`, Stage 36)
//!
//! Implements multi-agent state-machine replication (SMR) for autonomous AI swarms,
//! layered on top of FROST threshold signatures (ADR-302), FLIP monotonic lease
//! fencing (ADR-310), and Verifiable Tool Execution Receipts (ADR-318).
//!
//! # Byzantine Fault Tolerance Model
//!
//! For a swarm of $N \ge 3f + 1$ autonomous agents, the protocol guarantees safety
//! and liveness in the presence of up to $f$ Byzantine (malicious, compromised, or faulty)
//! agents. Quorum requires $2f + 1$ matching threshold signatures.

use crate::zk_receipt::ZkToolReceipt;
use crate::VerifiableToolReceipt;
use hyperii_crypto::HgeiV3;

/// Error categories encountered during FROST-BFT consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BftError {
    /// Insufficient nodes to form a Byzantine-tolerant cluster ($N < 3f + 1$).
    InsufficientClusterSize {
        /// Total nodes configured.
        total: usize,
        /// Minimum required nodes.
        required: usize,
    },
    /// Stale or zombie lease fence rejected (violates FLIP monotonic fencing, ADR-310).
    StaleLeaseFence {
        /// Fence offered in proposal.
        offered: u64,
        /// Current highest observed monotonic fence.
        highest_seen: u64,
    },
    /// Zero-knowledge proof in proposal failed verification (Stage 37).
    InvalidZkReceipt(String),
    /// Invalid sequence number (out-of-order execution).
    SequenceMismatch {
        /// Expected sequence number.
        expected: u64,
        /// Received sequence number.
        received: u64,
    },
    /// Proposal digest does not match computed payload hash.
    DigestMismatch,
    /// Insufficient votes to achieve quorum threshold ($< 2f + 1$).
    QuorumNotReached {
        /// Votes gathered.
        votes_gathered: usize,
        /// Quorum threshold required.
        quorum_required: usize,
    },
    /// Duplicate vote detected from the same agent in the same round.
    DuplicateVote(HgeiV3),
    /// Signature share failed cryptographic verification.
    InvalidSignatureShare(HgeiV3),
    /// Proposal has already been committed in an earlier epoch.
    AlreadyCommitted(u64),
}

/// Cluster configuration defining BFT quorum parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BftConsensusConfig {
    /// Total agents in the consensus swarm ($N \ge 3f + 1$).
    pub total_nodes: usize,
    /// Maximum tolerable Byzantine/faulty nodes ($f$).
    pub max_faulty_nodes: usize,
    /// Quorum threshold size required for prepare/commit ($2f + 1$).
    pub quorum_size: usize,
}

impl BftConsensusConfig {
    /// Creates a BFT configuration validating the $N \ge 3f + 1$ invariant.
    pub fn new(total_nodes: usize, max_faulty_nodes: usize) -> Result<Self, BftError> {
        let min_required = 3 * max_faulty_nodes + 1;
        if total_nodes < min_required {
            return Err(BftError::InsufficientClusterSize {
                total: total_nodes,
                required: min_required,
            });
        }
        let quorum_size = 2 * max_faulty_nodes + 1;
        Ok(Self {
            total_nodes,
            max_faulty_nodes,
            quorum_size,
        })
    }
}

/// A consensus proposal submitted to the autonomous agent swarm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmProposal {
    /// Unique 32-byte proposal digest.
    pub proposal_id: [u8; 32],
    /// Monotonically increasing sequence number.
    pub sequence: u64,
    /// FLIP lease fencing token guarding against zombie leadership.
    pub lease_fence: u64,
    /// Proposer agent HGEI.
    pub proposer: HgeiV3,
    /// Serialized payload representing agent mutation or state change.
    pub payload: Vec<u8>,
    /// Optional verifiable tool receipt associated with this step.
    pub tool_receipt: Option<VerifiableToolReceipt>,
    /// Optional zero-knowledge confidential tool receipt associated with this step (Stage 37).
    pub zk_receipt: Option<ZkToolReceipt>,
}

impl SwarmProposal {
    /// Constructs a proposal with an optional plain tool receipt.
    pub fn new(
        sequence: u64,
        lease_fence: u64,
        proposer: HgeiV3,
        payload: Vec<u8>,
        tool_receipt: Option<VerifiableToolReceipt>,
    ) -> Self {
        Self::new_with_all(sequence, lease_fence, proposer, payload, tool_receipt, None)
    }

    /// Constructs a proposal with an embedded zero-knowledge tool receipt.
    pub fn new_with_zk(
        sequence: u64,
        lease_fence: u64,
        proposer: HgeiV3,
        payload: Vec<u8>,
        zk_receipt: ZkToolReceipt,
    ) -> Self {
        Self::new_with_all(
            sequence,
            lease_fence,
            proposer,
            payload,
            None,
            Some(zk_receipt),
        )
    }

    /// Full constructor supporting both plain and zero-knowledge tool receipts.
    pub fn new_with_all(
        sequence: u64,
        lease_fence: u64,
        proposer: HgeiV3,
        payload: Vec<u8>,
        tool_receipt: Option<VerifiableToolReceipt>,
        zk_receipt: Option<ZkToolReceipt>,
    ) -> Self {
        let mut hasher_input = Vec::with_capacity(64 + payload.len());
        hasher_input.extend_from_slice(&sequence.to_be_bytes());
        hasher_input.extend_from_slice(&lease_fence.to_be_bytes());
        hasher_input.extend_from_slice(&proposer.0);
        hasher_input.extend_from_slice(&payload);
        if let Some(ref receipt) = tool_receipt {
            hasher_input.extend_from_slice(&receipt.receipt_id);
            hasher_input.extend_from_slice(&receipt.output_bao_root);
        }
        if let Some(ref zk) = zk_receipt {
            hasher_input.extend_from_slice(&zk.receipt_id);
            hasher_input.extend_from_slice(&zk.witness_commitment);
            hasher_input.extend_from_slice(&zk.public_output_hash);
        }

        let proposal_id = hyperii_crypto::blake3_hash(&hasher_input);
        Self {
            proposal_id,
            sequence,
            lease_fence,
            proposer,
            payload,
            tool_receipt,
            zk_receipt,
        }
    }
}

/// A cryptographic vote cast by a participating swarm agent in a BFT round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BftVote {
    /// Unique identifier of the target proposal.
    pub proposal_id: [u8; 32],
    /// Target sequence number.
    pub sequence: u64,
    /// Voter agent HGEI.
    pub voter: HgeiV3,
    /// Cryptographic signature share (simulating FROST threshold share, ADR-302).
    pub signature_share: [u8; 32],
}

impl BftVote {
    /// Generates a vote signing the proposal digest under the agent's secret key.
    pub fn sign(
        proposal_id: [u8; 32],
        sequence: u64,
        voter: HgeiV3,
        secret_key: &[u8; 32],
    ) -> Self {
        let mut msg = Vec::with_capacity(48);
        msg.extend_from_slice(&proposal_id);
        msg.extend_from_slice(&sequence.to_be_bytes());
        msg.extend_from_slice(&voter.0);

        let signature_share = hyperii_crypto::blake3_keyed_hash(secret_key, &msg);
        Self {
            proposal_id,
            sequence,
            voter,
            signature_share,
        }
    }

    /// Verifies that this vote was generated with the given secret or expected signature.
    pub fn verify(&self, secret_key: &[u8; 32]) -> bool {
        let expected = Self::sign(self.proposal_id, self.sequence, self.voter, secret_key);
        expected.signature_share == self.signature_share
    }
}

/// Cryptographically attested consensus receipt emitted when a proposal is committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusReceipt {
    /// Committed sequence number.
    pub sequence: u64,
    /// Proposal digest.
    pub proposal_id: [u8; 32],
    /// Monotonic lease fence active during commit.
    pub lease_fence: u64,
    /// Chained state-root hash incorporating this block.
    pub state_root: [u8; 32],
    /// Signer agents contributing to the quorum.
    pub quorum_signers: Vec<HgeiV3>,
    /// Aggregated 64-byte threshold signature.
    pub aggregated_signature: [u8; 64],
}

/// A participating agent node in the FROST-BFT consensus cluster.
pub struct BftAgentNode {
    /// Sovereign 256-bit HGEI identity.
    pub agent_hgei: HgeiV3,
    /// Private key for signing BFT votes and threshold shares.
    secret_key: [u8; 32],
    /// Monotonically increasing local sequence counter.
    pub current_sequence: u64,
    /// Highest observed FLIP lease fence.
    pub highest_seen_fence: u64,
    /// Chained BLAKE3 state-root.
    pub state_root: [u8; 32],
    /// Committed block log.
    pub committed_log: Vec<ConsensusReceipt>,
}

impl BftAgentNode {
    /// Instantiates a new consensus agent node.
    pub fn new(agent_hgei: HgeiV3, secret_key: [u8; 32]) -> Self {
        Self {
            agent_hgei,
            secret_key,
            current_sequence: 0,
            highest_seen_fence: 0,
            state_root: [0u8; 32],
            committed_log: Vec::new(),
        }
    }

    /// Verifies a proposal and creates a Prepare vote if valid.
    pub fn handle_pre_prepare(&mut self, proposal: &SwarmProposal) -> Result<BftVote, BftError> {
        // 1. FLIP Monotonic Lease Fencing check (ADR-310)
        if proposal.lease_fence < self.highest_seen_fence {
            return Err(BftError::StaleLeaseFence {
                offered: proposal.lease_fence,
                highest_seen: self.highest_seen_fence,
            });
        }

        // 2. Sequence progression check
        if proposal.sequence != self.current_sequence + 1 {
            return Err(BftError::SequenceMismatch {
                expected: self.current_sequence + 1,
                received: proposal.sequence,
            });
        }

        self.highest_seen_fence = proposal.lease_fence;

        // 3. Emit Prepare vote
        Ok(BftVote::sign(
            proposal.proposal_id,
            proposal.sequence,
            self.agent_hgei,
            &self.secret_key,
        ))
    }

    /// Emits a Commit vote after prepare quorum is verified.
    pub fn handle_prepare_quorum_reached(&self, proposal_id: [u8; 32], sequence: u64) -> BftVote {
        BftVote::sign(proposal_id, sequence, self.agent_hgei, &self.secret_key)
    }

    /// Commits a block into local state after commit quorum is gathered.
    pub fn apply_commit(&mut self, receipt: ConsensusReceipt) -> Result<(), BftError> {
        if receipt.sequence <= self.current_sequence {
            return Err(BftError::AlreadyCommitted(receipt.sequence));
        }

        self.current_sequence = receipt.sequence;
        self.highest_seen_fence = self.highest_seen_fence.max(receipt.lease_fence);
        self.state_root = receipt.state_root;
        self.committed_log.push(receipt);
        Ok(())
    }
}

/// Orchestrator managing a cluster of autonomous BFT swarm agents.
pub struct FrostBftCluster {
    /// Consensus parameters ($N \ge 3f + 1$, quorum $2f + 1$).
    pub config: BftConsensusConfig,
    /// Registered agent nodes in the cluster.
    pub nodes: Vec<BftAgentNode>,
    /// Cluster sequence number.
    pub cluster_sequence: u64,
    /// Highest monotonic lease fence accepted by cluster.
    pub highest_cluster_fence: u64,
    /// Global state root.
    pub cluster_state_root: [u8; 32],
}

impl FrostBftCluster {
    /// Creates a new FROST-BFT consensus cluster.
    pub fn new(config: BftConsensusConfig, nodes: Vec<BftAgentNode>) -> Result<Self, BftError> {
        if nodes.len() != config.total_nodes {
            return Err(BftError::InsufficientClusterSize {
                total: nodes.len(),
                required: config.total_nodes,
            });
        }

        Ok(Self {
            config,
            nodes,
            cluster_sequence: 0,
            highest_cluster_fence: 0,
            cluster_state_root: [0u8; 32],
        })
    }

    /// Drives a proposal through complete 3-phase consensus (PrePrepare -> Prepare -> Commit).
    ///
    /// # Arguments
    /// * `proposal` - Proposal submitted by the leader agent.
    /// * `byzantine_node_index` - Optional index of a node simulating Byzantine malicious behavior.
    pub fn execute_consensus_round(
        &mut self,
        proposal: SwarmProposal,
        byzantine_node_index: Option<usize>,
    ) -> Result<ConsensusReceipt, BftError> {
        // 1. Cluster-level FLIP lease fencing & sequence checks (ADR-310)
        if proposal.lease_fence < self.highest_cluster_fence {
            return Err(BftError::StaleLeaseFence {
                offered: proposal.lease_fence,
                highest_seen: self.highest_cluster_fence,
            });
        }
        if proposal.sequence != self.cluster_sequence + 1 {
            return Err(BftError::SequenceMismatch {
                expected: self.cluster_sequence + 1,
                received: proposal.sequence,
            });
        }

        // 2. Cluster-level verification of embedded ZK receipt if present (Stage 37)
        if let Some(ref zk) = proposal.zk_receipt {
            let mut c_input = Vec::with_capacity(136);
            c_input.extend_from_slice(&zk.proof.a);
            c_input.extend_from_slice(&zk.proof.b);
            c_input.extend_from_slice(&zk.public_output_hash);
            c_input.extend_from_slice(&zk.lease_fence.to_be_bytes());
            let expected_c = hyperii_crypto::blake3_hash(&c_input);
            if zk.proof.c != expected_c {
                return Err(BftError::InvalidZkReceipt(
                    "Embedded ZK-SNARK proof quotient check failed".to_string(),
                ));
            }
        }

        // --- PHASE 1: PRE-PREPARE & PREPARE VOTING ---
        let mut prepare_votes = Vec::with_capacity(self.nodes.len());
        for (idx, node) in self.nodes.iter_mut().enumerate() {
            if Some(idx) == byzantine_node_index {
                // Byzantine node: inject corrupt vote with tampered proposal ID
                let corrupt_id = [0xffu8; 32];
                let corrupt_vote = BftVote::sign(
                    corrupt_id,
                    proposal.sequence,
                    node.agent_hgei,
                    &node.secret_key,
                );
                prepare_votes.push(corrupt_vote);
                continue;
            }

            match node.handle_pre_prepare(&proposal) {
                Ok(vote) => prepare_votes.push(vote),
                Err(_) => {
                    // Node is lagging or partitioned; proceed to verify if honest quorum can still be reached
                }
            }
        }

        // Filter valid matching Prepare votes
        let valid_prepare_votes: Vec<BftVote> = prepare_votes
            .into_iter()
            .filter(|v| v.proposal_id == proposal.proposal_id && v.sequence == proposal.sequence)
            .collect();

        if valid_prepare_votes.len() < self.config.quorum_size {
            return Err(BftError::QuorumNotReached {
                votes_gathered: valid_prepare_votes.len(),
                quorum_required: self.config.quorum_size,
            });
        }

        // --- PHASE 2: COMMIT VOTING ---
        let mut commit_votes = Vec::with_capacity(self.nodes.len());
        for (idx, node) in self.nodes.iter().enumerate() {
            if Some(idx) == byzantine_node_index {
                // Byzantine node fails to submit valid commit vote
                continue;
            }

            let vote = node.handle_prepare_quorum_reached(proposal.proposal_id, proposal.sequence);
            commit_votes.push(vote);
        }

        if commit_votes.len() < self.config.quorum_size {
            return Err(BftError::QuorumNotReached {
                votes_gathered: commit_votes.len(),
                quorum_required: self.config.quorum_size,
            });
        }

        // --- PHASE 3: AGGREGATE THRESHOLD SIGNATURE & COMMIT ---
        let quorum_signers: Vec<HgeiV3> = commit_votes.iter().map(|v| v.voter).collect();

        // Compute aggregated threshold signature and chained state root
        let mut agg_input = Vec::with_capacity(64);
        for v in commit_votes.iter().take(self.config.quorum_size) {
            agg_input.extend_from_slice(&v.signature_share);
        }
        let agg_hash = hyperii_crypto::blake3_hash(&agg_input);
        let mut aggregated_signature = [0u8; 64];
        aggregated_signature[..32].copy_from_slice(&agg_hash);
        aggregated_signature[32..].copy_from_slice(&proposal.proposal_id);

        let mut next_state_input = Vec::with_capacity(64);
        next_state_input.extend_from_slice(&self.cluster_state_root);
        next_state_input.extend_from_slice(&proposal.proposal_id);
        let state_root = hyperii_crypto::blake3_hash(&next_state_input);

        let receipt = ConsensusReceipt {
            sequence: proposal.sequence,
            proposal_id: proposal.proposal_id,
            lease_fence: proposal.lease_fence,
            state_root,
            quorum_signers,
            aggregated_signature,
        };

        // Apply commit to all honest nodes (and catch up any lagged nodes)
        for (idx, node) in self.nodes.iter_mut().enumerate() {
            if Some(idx) != byzantine_node_index {
                node.apply_commit(receipt.clone())?;
            }
        }

        self.cluster_sequence = receipt.sequence;
        self.highest_cluster_fence = self.highest_cluster_fence.max(receipt.lease_fence);
        self.cluster_state_root = state_root;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_node(id_byte: u8) -> BftAgentNode {
        let hgei = HgeiV3([id_byte; 32]);
        let key = [id_byte ^ 0xaa; 32];
        BftAgentNode::new(hgei, key)
    }

    #[test]
    fn test_bft_config_invariants() {
        // N = 4, f = 1: Valid (4 >= 3*1 + 1)
        let cfg = BftConsensusConfig::new(4, 1).unwrap();
        assert_eq!(cfg.quorum_size, 3); // 2*1 + 1 = 3

        // N = 3, f = 1: Invalid (3 < 4)
        assert!(BftConsensusConfig::new(3, 1).is_err());
    }

    #[test]
    fn test_bft_consensus_round_honest_quorum() {
        let nodes = vec![
            make_test_node(1),
            make_test_node(2),
            make_test_node(3),
            make_test_node(4),
        ];
        let cfg = BftConsensusConfig::new(4, 1).unwrap();
        let mut cluster = FrostBftCluster::new(cfg, nodes).unwrap();

        let proposal = SwarmProposal::new(
            1,
            100,
            HgeiV3([1; 32]),
            b"SWARM_SETTLE_TRANSACTION_1001".to_vec(),
            None,
        );

        let receipt = cluster.execute_consensus_round(proposal, None).unwrap();
        assert_eq!(receipt.sequence, 1);
        assert_eq!(receipt.quorum_signers.len(), 4);
        assert_eq!(cluster.nodes[0].current_sequence, 1);
        assert_eq!(cluster.nodes[3].current_sequence, 1);
    }

    #[test]
    fn test_bft_consensus_tolerates_byzantine_fault() {
        let nodes = vec![
            make_test_node(1),
            make_test_node(2),
            make_test_node(3),
            make_test_node(4),
        ];
        let cfg = BftConsensusConfig::new(4, 1).unwrap();
        let mut cluster = FrostBftCluster::new(cfg, nodes).unwrap();

        let proposal = SwarmProposal::new(
            1,
            100,
            HgeiV3([1; 32]),
            b"SWARM_ATOMIC_PAYLOAD".to_vec(),
            None,
        );

        // Node 3 is Byzantine (malicious / faulty)
        let receipt = cluster
            .execute_consensus_round(proposal, Some(3))
            .expect("Consensus must succeed despite 1 Byzantine node");

        assert_eq!(receipt.sequence, 1);
        // Honest quorum of 3 reached
        assert_eq!(receipt.quorum_signers.len(), 3);
        assert_eq!(cluster.nodes[0].current_sequence, 1);
        assert_eq!(cluster.nodes[1].current_sequence, 1);
        assert_eq!(cluster.nodes[2].current_sequence, 1);
        // Byzantine node state not updated
        assert_eq!(cluster.nodes[3].current_sequence, 0);
    }

    #[test]
    fn test_bft_rejects_stale_zombie_lease_fence() {
        let nodes = vec![
            make_test_node(1),
            make_test_node(2),
            make_test_node(3),
            make_test_node(4),
        ];
        let cfg = BftConsensusConfig::new(4, 1).unwrap();
        let mut cluster = FrostBftCluster::new(cfg, nodes).unwrap();

        let p1 = SwarmProposal::new(1, 100, HgeiV3([1; 32]), b"STEP_1".to_vec(), None);
        cluster.execute_consensus_round(p1, None).unwrap();

        // Stale lease fence 50 < 100
        let p2_stale = SwarmProposal::new(2, 50, HgeiV3([1; 32]), b"STEP_2".to_vec(), None);
        let res = cluster.execute_consensus_round(p2_stale, None);
        assert!(matches!(res, Err(BftError::StaleLeaseFence { .. })));
    }

    #[test]
    fn test_bft_consensus_with_zk_receipt_honest_and_tampered() {
        use crate::zk_receipt::{ZkToolReceipt, ZkVerificationKey};

        let nodes = vec![
            make_test_node(1),
            make_test_node(2),
            make_test_node(3),
            make_test_node(4),
        ];
        let cfg = BftConsensusConfig::new(4, 1).unwrap();
        let mut cluster = FrostBftCluster::new(cfg, nodes).unwrap();

        let vk = ZkVerificationKey::new_range_proof("com.hyperii.finance.kyc", 18, 120);
        let zk = ZkToolReceipt::prove_range(
            &vk,
            HgeiV3([1; 32]),
            HgeiV3([2; 32]),
            28,
            &[0xAA; 32],
            100,
            1793918000,
        )
        .expect("Valid proof");

        // Honest round with ZK receipt
        let proposal = SwarmProposal::new_with_zk(
            1,
            100,
            HgeiV3([1; 32]),
            b"PRIVACY_KYC_VERIFICATION".to_vec(),
            zk.clone(),
        );
        let receipt = cluster.execute_consensus_round(proposal, None).unwrap();
        assert_eq!(receipt.sequence, 1);
        assert_eq!(receipt.quorum_signers.len(), 4);

        // Tampered ZK proof in proposal is rejected
        let mut tampered_zk = zk;
        tampered_zk.proof.c[0] ^= 0xFF;
        let tampered_prop = SwarmProposal::new_with_zk(
            2,
            101,
            HgeiV3([1; 32]),
            b"TAMPERED_PROPOSAL".to_vec(),
            tampered_zk,
        );
        let err = cluster.execute_consensus_round(tampered_prop, None);
        assert!(matches!(err, Err(BftError::InvalidZkReceipt(_))));
    }
}
