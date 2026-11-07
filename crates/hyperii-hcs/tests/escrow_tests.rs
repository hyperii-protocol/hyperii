//! HyperII v3.0 Stage 46 Integration Tests: Autonomous Multi-Agent Dispute Resolution & FROST Arbitrated Escrow (`ADR-332`)

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::escrow::{
    ArbitrationVerdict, DisputeCase, DisputeClaimType, EscrowContract, EscrowStatus, JurorVote,
    VoteVerdict,
};

#[test]
fn integration_stage46_escrow_cooperative_release_flow() {
    let escrow_id = [0x46u8; 32];
    let buyer = HgeiV3([0x01u8; 32]);
    let seller = HgeiV3([0x02u8; 32]);

    // Deposit 2,000,000 nano-credits ($0.02), seller posts 1,000,000 collateral stake
    let mut escrow = EscrowContract::open(escrow_id, buyer, seller, 2_000_000, 1_000_000, 500);
    assert_eq!(escrow.status, EscrowStatus::Funded);

    let (buyer_payout, seller_payout) = escrow.release_cooperative().expect("release succeeds");
    assert_eq!(buyer_payout, 0);
    assert_eq!(seller_payout, 3_000_000); // Deposit + stake returned to seller
    assert_eq!(escrow.status, EscrowStatus::Released);
}

#[test]
fn integration_stage46_dispute_over_corrupt_bao_chunk_and_slashing() {
    let escrow_id = [0x50u8; 32];
    let buyer = HgeiV3([0x10u8; 32]);
    let seller = HgeiV3([0x20u8; 32]);

    let mut escrow = EscrowContract::open(escrow_id, buyer, seller, 1_000_000, 500_000, 100);

    // Simulated Bao chunk corruption evidence
    let expected_root = [0xAAu8; 32];
    let corrupt_chunk = [0xEEu8; 1024];

    // Evaluate evidence: should detect corruption
    let is_corrupted = EscrowContract::evaluate_evidence(
        DisputeClaimType::CorruptBaoChunk,
        &corrupt_chunk,
        &expected_root,
    )
    .expect("evidence evaluation succeeds");
    assert!(is_corrupted, "Corrupted Bao chunk must be detected");

    // Open formal dispute
    let dispute_id = [0x77u8; 32];
    let case = escrow
        .raise_dispute(dispute_id, buyer, DisputeClaimType::CorruptBaoChunk, 10, 30)
        .expect("dispute raised");
    assert_eq!(escrow.status, EscrowStatus::Disputed);

    // Test wire encoding for dispute case
    let case_wire = case.to_wire_bytes();
    assert_eq!(case_wire.len(), DisputeCase::WIRE_LEN);
    let parsed_case = DisputeCase::from_wire_bytes(&case_wire).expect("case wire parsing succeeds");
    assert_eq!(parsed_case.dispute_id, dispute_id);

    // Jury setup: 5 agents, threshold 3
    let master_seed = [0x99u8; 32];
    let juror_seeds = [[0x01u8; 32], [0x02u8; 32], [0x03u8; 32], [0x04u8; 32]];

    let mut votes = Vec::new();
    for (i, seed) in juror_seeds.iter().enumerate() {
        let juror_idx = (i + 1) as u8;
        let vote = JurorVote::sign(
            juror_idx,
            HgeiV3([juror_idx; 32]),
            &dispute_id,
            VoteVerdict::SlashDefendantAndRefund,
            seed,
        );
        assert!(vote.verify(&dispute_id, seed));
        votes.push(vote);
    }

    // Aggregate verdict with threshold 3 out of 5 (we provided 4 votes)
    let verdict = EscrowContract::aggregate_verdict(&parsed_case, &votes, 3, 5, &master_seed)
        .expect("aggregation succeeds");

    assert_eq!(verdict.approving_juror_count, 4);
    assert_eq!(verdict.resolution, VoteVerdict::SlashDefendantAndRefund);
    assert_eq!(verdict.awarded_amount, 1_000_000);
    assert_eq!(verdict.penalty_amount, 500_000);

    // Test wire encoding for verdict
    let verdict_wire = verdict.to_wire_bytes();
    assert_eq!(verdict_wire.len(), ArbitrationVerdict::WIRE_LEN);
    let parsed_verdict =
        ArbitrationVerdict::from_wire_bytes(&verdict_wire).expect("verdict wire parsing succeeds");
    assert_eq!(parsed_verdict.verdict_id, verdict.verdict_id);

    // Execute arbitration: Buyer gets 1,000,000 (deposit refund) + 500,000 (slashed penalty)
    let (buyer_payout, seller_payout) = escrow
        .execute_arbitration(&parsed_verdict)
        .expect("execution succeeds");
    assert_eq!(buyer_payout, 1_500_000);
    assert_eq!(seller_payout, 0);
    assert_eq!(escrow.status, EscrowStatus::Arbitrated);
}

#[test]
fn integration_stage46_dispute_over_invalid_zk_receipt() {
    let escrow_id = [0x60u8; 32];
    let buyer = HgeiV3([0x30u8; 32]);
    let seller = HgeiV3([0x40u8; 32]);

    let mut escrow = EscrowContract::open(escrow_id, buyer, seller, 800_000, 400_000, 200);

    // Simulated invalid/corrupted ZK proof wire bytes (missing PQZK magic)
    let bad_zk_wire = [0x00u8; 200];
    let dummy_root = [0x00u8; 32];
    let is_invalid = EscrowContract::evaluate_evidence(
        DisputeClaimType::InvalidZkProof,
        &bad_zk_wire,
        &dummy_root,
    )
    .expect("evidence evaluation succeeds");
    assert!(is_invalid, "Invalid ZK proof must be detected");

    let dispute_id = [0x88u8; 32];
    let case = escrow
        .raise_dispute(dispute_id, buyer, DisputeClaimType::InvalidZkProof, 50, 80)
        .expect("dispute raised");

    let master_seed = [0x55u8; 32];
    let juror_seeds = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
    let mut votes = Vec::new();
    for (i, seed) in juror_seeds.iter().enumerate() {
        let juror_idx = (i + 1) as u8;
        let vote = JurorVote::sign(
            juror_idx,
            HgeiV3([juror_idx; 32]),
            &dispute_id,
            VoteVerdict::SlashDefendantAndRefund,
            seed,
        );
        votes.push(vote);
    }

    let verdict = EscrowContract::aggregate_verdict(&case, &votes, 3, 3, &master_seed)
        .expect("aggregation succeeds");
    let (buyer_payout, seller_payout) = escrow
        .execute_arbitration(&verdict)
        .expect("execution succeeds");
    assert_eq!(buyer_payout, 800_000 + 400_000);
    assert_eq!(seller_payout, 0);
}

#[test]
fn integration_stage46_frivolous_dispute_awarded_to_honest_seller() {
    let escrow_id = [0x70u8; 32];
    let buyer = HgeiV3([0x50u8; 32]);
    let seller = HgeiV3([0x60u8; 32]);

    let mut escrow = EscrowContract::open(escrow_id, buyer, seller, 600_000, 300_000, 300);

    let dispute_id = [0x99u8; 32];
    let case = escrow
        .raise_dispute(
            dispute_id,
            buyer,
            DisputeClaimType::TimeoutNonDelivery,
            100,
            120,
        )
        .expect("dispute raised");

    // Honest delivery occurred before deadline; Jurors vote AwardDefendant
    let master_seed = [0x33u8; 32];
    let juror_seeds = [[0xA1u8; 32], [0xA2u8; 32], [0xA3u8; 32]];
    let mut votes = Vec::new();
    for (i, seed) in juror_seeds.iter().enumerate() {
        let juror_idx = (i + 1) as u8;
        let vote = JurorVote::sign(
            juror_idx,
            HgeiV3([juror_idx; 32]),
            &dispute_id,
            VoteVerdict::AwardDefendant,
            seed,
        );
        votes.push(vote);
    }

    let verdict = EscrowContract::aggregate_verdict(&case, &votes, 3, 3, &master_seed)
        .expect("aggregation succeeds");
    assert_eq!(verdict.resolution, VoteVerdict::AwardDefendant);

    let (buyer_payout, seller_payout) = escrow
        .execute_arbitration(&verdict)
        .expect("execution succeeds");
    assert_eq!(buyer_payout, 0);
    assert_eq!(seller_payout, 900_000); // Deposit (600,000) + stake (300,000)
    assert_eq!(escrow.status, EscrowStatus::Arbitrated);
}
