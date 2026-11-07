#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hcs` Zero-Knowledge Confidential Tool Execution (Stage 37)

use hyperii_crypto::HgeiV3;
use hyperii_hcs::{
    BftAgentNode, BftConsensusConfig, BftError, Fp256, FrostBftCluster, SwarmProposal,
    ZkConstraintType, ZkError, ZkToolReceipt, ZkVerificationKey,
};

#[test]
fn integration_stage37_zk_private_financial_credit_risk_evaluation() {
    let vk = ZkVerificationKey::new_policy("com.hyperii.finance.risk_policy:v1", 300, 1500);
    let agent_prover = HgeiV3::from_inception_bytes(b"hyperii:agent:quant_prover");
    let agent_auditor = HgeiV3::from_inception_bytes(b"hyperii:agent:regulator_auditor");
    let salt = [0x42u8; 32];

    // Case 1: Portfolio leverage = 220 bps (<= 300), reserve = 1650 bps (>= 1500)
    let receipt = ZkToolReceipt::prove_policy(
        &vk,
        agent_prover,
        agent_auditor,
        220,
        1650,
        &salt,
        1001,
        1793920000,
    )
    .expect("Compliant portfolio proof");

    assert_eq!(receipt.constraint_type, ZkConstraintType::PolicyCompliance);
    assert_ne!(receipt.witness_commitment, [0u8; 32]);
    assert_ne!(receipt.public_output_hash, [0u8; 32]);
    assert!(receipt.verify(&vk).is_ok());

    // Wire serialization roundtrip
    let wire = receipt.encode();
    let decoded = ZkToolReceipt::decode(&wire).expect("Decoded wire bytes");
    assert_eq!(receipt, decoded);
    assert!(decoded.verify(&vk).is_ok());

    // Case 2: Violation of policy (leverage 350 > 300) fails at proof generation
    let err = ZkToolReceipt::prove_policy(
        &vk,
        agent_prover,
        agent_auditor,
        350,
        1650,
        &salt,
        1002,
        1793920000,
    );
    assert!(matches!(err, Err(ZkError::ConstraintViolation(_))));
}

#[test]
fn integration_stage37_zk_confidential_healthcare_genomic_attestation() {
    // Model: Risk Index y = 2*x^2 + 3*x + 5 mod q
    let a = Fp256::from_u64(2).to_bytes();
    let b = Fp256::from_u64(3).to_bytes();
    let c = Fp256::from_u64(5).to_bytes();
    let vk = ZkVerificationKey::new_arithmetic("com.hyperii.health.genomic_risk:v1", a, b, c);

    let prover = HgeiV3::from_inception_bytes(b"hyperii:agent:genomic_lab");
    let verifier = HgeiV3::from_inception_bytes(b"hyperii:agent:hospital_coordinator");
    let confidential_biomarker = Fp256::from_u64(6).to_bytes(); // y = 2*(36) + 3*(6) + 5 = 72 + 18 + 5 = 95
    let salt = [0x99u8; 32];

    let receipt = ZkToolReceipt::prove_arithmetic(
        &vk,
        prover,
        verifier,
        &confidential_biomarker,
        &salt,
        2001,
        1793921000,
    )
    .expect("Valid genomic proof");

    assert_eq!(
        Fp256::from_bytes(&receipt.public_output_hash),
        Fp256::from_u64(95)
    );
    assert!(receipt.verify(&vk).is_ok());

    // Tampered proof detection: bit flip in quotient C
    let mut tampered = receipt.clone();
    tampered.proof.c[10] ^= 0x01;
    assert_eq!(tampered.verify(&vk), Err(ZkError::ProofVerificationFailed));

    // Tampered public output hash detection
    let mut tampered_output = receipt;
    tampered_output.public_output_hash[0] ^= 0xFF;
    assert_eq!(
        tampered_output.verify(&vk),
        Err(ZkError::ProofVerificationFailed)
    );
}

#[test]
fn integration_stage37_zk_swarm_consensus_settlement() {
    let nodes = vec![
        BftAgentNode::new(HgeiV3([1; 32]), [0x11; 32]),
        BftAgentNode::new(HgeiV3([2; 32]), [0x22; 32]),
        BftAgentNode::new(HgeiV3([3; 32]), [0x33; 32]),
        BftAgentNode::new(HgeiV3([4; 32]), [0x44; 32]),
    ];
    let cfg = BftConsensusConfig::new(4, 1).expect("N=4, f=1");
    let mut cluster = FrostBftCluster::new(cfg, nodes).expect("Cluster init");

    // Prover creates confidential range proof for an AI agent operation
    let vk = ZkVerificationKey::new_range_proof("com.hyperii.agent.sla_guarantee", 10, 500);
    let prover = HgeiV3([1; 32]);
    let verifier = HgeiV3([2; 32]);
    let zk = ZkToolReceipt::prove_range(&vk, prover, verifier, 42, &[0x33; 32], 500, 1793922000)
        .expect("Valid SLA proof");

    // Propose round with embedded ZK receipt
    let proposal = SwarmProposal::new_with_zk(
        1,
        500,
        prover,
        b"CONFIDENTIAL_AGENT_WORKFLOW_BLOCK".to_vec(),
        zk.clone(),
    );

    let receipt = cluster
        .execute_consensus_round(proposal, None)
        .expect("Consensus round 1 with ZK receipt must commit");
    assert_eq!(receipt.sequence, 1);
    assert_eq!(receipt.quorum_signers.len(), 4);
    assert_ne!(receipt.state_root, [0u8; 32]);

    // Proposing with a corrupted ZK receipt must fail consensus immediately
    let mut bad_zk = zk;
    bad_zk.proof.c[0] ^= 0xFF;
    let bad_proposal =
        SwarmProposal::new_with_zk(2, 501, prover, b"MALICIOUS_BLOCK".to_vec(), bad_zk);
    let err = cluster.execute_consensus_round(bad_proposal, None);
    assert!(matches!(err, Err(BftError::InvalidZkReceipt(_))));
}
