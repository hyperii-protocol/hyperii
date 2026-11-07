#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hcs` Byzantine-Tolerant Swarm Consensus (Stage 36)

use hyperii_crypto::HgeiV3;
use hyperii_hcs::{
    BftAgentNode, BftConsensusConfig, BftError, FrostBftCluster, SwarmProposal,
    VerifiableToolReceipt,
};

fn create_agent(id: u8) -> BftAgentNode {
    let hgei = HgeiV3([id; 32]);
    let key = [id ^ 0x5a; 32];
    BftAgentNode::new(hgei, key)
}

#[test]
fn integration_stage36_bft_chained_state_machine_replication() {
    let nodes = vec![
        create_agent(1),
        create_agent(2),
        create_agent(3),
        create_agent(4),
    ];
    let cfg = BftConsensusConfig::new(4, 1).expect("N=4, f=1 is valid");
    let mut cluster = FrostBftCluster::new(cfg, nodes).expect("Cluster initialized");

    let leader_hgei = HgeiV3([1; 32]);

    // Round 1: Commit Order #1001
    let p1 = SwarmProposal::new(
        1,
        100,
        leader_hgei,
        b"{\"action\":\"CreateOrder\",\"order_id\":1001,\"amount\":5000}".to_vec(),
        None,
    );
    let r1 = cluster
        .execute_consensus_round(p1, None)
        .expect("Round 1 must succeed");
    assert_eq!(r1.sequence, 1);
    assert_ne!(r1.state_root, [0u8; 32]);

    // Round 2: Commit Order #1002 with Verifiable Tool Receipt
    let agent_b = HgeiV3([2; 32]);
    let agent_c = HgeiV3([3; 32]);
    let c_key = [3 ^ 0x5a; 32];
    let tool_receipt = VerifiableToolReceipt::generate(
        agent_b,
        agent_c,
        &c_key,
        "com.hyperii.settlement".to_string(),
        "SettleEscrow".to_string(),
        b"INPUT_ESCROW_BATCH_99",
        b"OUTPUT_ESCROW_PROOF_42",
        1793916000,
        None,
    );
    assert!(tool_receipt.verify(&c_key));

    let p2 = SwarmProposal::new(
        2,
        101,
        leader_hgei,
        b"{\"action\":\"SettleEscrow\",\"order_id\":1001}".to_vec(),
        Some(tool_receipt),
    );
    let r2 = cluster
        .execute_consensus_round(p2, None)
        .expect("Round 2 must succeed");
    assert_eq!(r2.sequence, 2);
    assert_ne!(r2.state_root, r1.state_root);

    // Verify all 4 honest nodes have identical state roots and sequence numbers
    for node in &cluster.nodes {
        assert_eq!(node.current_sequence, 2);
        assert_eq!(node.state_root, r2.state_root);
        assert_eq!(node.committed_log.len(), 2);
    }
}

#[test]
fn integration_stage36_bft_byzantine_fault_injection_resilience() {
    let nodes = vec![
        create_agent(1),
        create_agent(2),
        create_agent(3),
        create_agent(4),
    ];
    let cfg = BftConsensusConfig::new(4, 1).unwrap();
    let mut cluster = FrostBftCluster::new(cfg, nodes).unwrap();

    let leader = HgeiV3([1; 32]);
    let proposal = SwarmProposal::new(
        1,
        200,
        leader,
        b"CRITICAL_SWARM_MUTATION_STATE".to_vec(),
        None,
    );

    // Node index 2 (agent 3) acts as Byzantine malicious node
    let receipt = cluster
        .execute_consensus_round(proposal, Some(2))
        .expect("Cluster must tolerate 1 Byzantine node without halting");

    assert_eq!(receipt.sequence, 1);
    assert_eq!(receipt.quorum_signers.len(), 3);

    // Honest nodes committed
    assert_eq!(cluster.nodes[0].current_sequence, 1);
    assert_eq!(cluster.nodes[1].current_sequence, 1);
    assert_eq!(cluster.nodes[3].current_sequence, 1);

    // Byzantine node was not committed
    assert_eq!(cluster.nodes[2].current_sequence, 0);
}

#[test]
fn integration_stage36_bft_flip_fencing_rejects_zombie_proposal() {
    let nodes = vec![
        create_agent(1),
        create_agent(2),
        create_agent(3),
        create_agent(4),
    ];
    let cfg = BftConsensusConfig::new(4, 1).unwrap();
    let mut cluster = FrostBftCluster::new(cfg, nodes).unwrap();

    let leader = HgeiV3([1; 32]);

    // Active leader advances fence to 500
    let p1 = SwarmProposal::new(1, 500, leader, b"LEADER_FENCE_500".to_vec(), None);
    cluster.execute_consensus_round(p1, None).unwrap();

    // Zombie leader tries to propose block with old lease fence 499
    let zombie = HgeiV3([2; 32]);
    let p_zombie = SwarmProposal::new(2, 499, zombie, b"ZOMBIE_SPLIT_BRAIN_WRITE".to_vec(), None);
    let err = cluster
        .execute_consensus_round(p_zombie, None)
        .expect_err("Stale zombie lease fence MUST be rejected");

    assert!(matches!(
        err,
        BftError::StaleLeaseFence {
            offered: 499,
            highest_seen: 500
        }
    ));
}
