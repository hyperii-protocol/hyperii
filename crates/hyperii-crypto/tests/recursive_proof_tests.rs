#![forbid(unsafe_code)]

use hyperii_crypto::recursive_proof::{
    RecursiveProofAggregationDescriptor, RecursiveProofAggregationEngine, RecursiveProofError,
    MAX_AGGREGATION_LATENCY_NS, RECURSIVE_PROOF_WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage97_recursive_proof_multi_level_tree_aggregation() {
    let auth_key = [0x7Cu8; 32];
    let agg_node = HgeiV3([0x33u8; 32]);
    let engine = RecursiveProofAggregationEngine::new(agg_node, auth_key);

    // Round 1: Leaf level proofs (4 sub-proofs)
    let leaves_r1 = vec![[0x11u8; 32], [0x12u8; 32], [0x13u8; 32], [0x14u8; 32]];
    let manifest1 = engine
        .execute_step1_accumulate_sub_proofs(1, &leaves_r1)
        .expect("Round 1 Step 1 ok");
    let (cross1, acc1) = engine
        .execute_step2_recursive_folding_step(1, [0u8; 32], manifest1, &[0xA1u8; 32])
        .expect("Round 1 Step 2 ok");
    let desc1 = engine
        .execute_step3_synthesize_master_snark_and_latch(
            1,
            1,
            leaves_r1.len() as u16,
            manifest1,
            cross1,
            acc1,
            40_000,
        )
        .expect("Round 1 Step 3 ok");

    assert_eq!(desc1.aggregation_epoch_round, 1);
    assert_eq!(desc1.aggregated_proof_count, 4);
    assert!(engine.verify_recursive_descriptor(&desc1).is_ok());

    // Round 2: Higher level recursion folding prior accumulator state
    let leaves_r2 = vec![desc1.master_snark_proof_root, [0x21u8; 32], [0x22u8; 32]];
    let manifest2 = engine
        .execute_step1_accumulate_sub_proofs(2, &leaves_r2)
        .expect("Round 2 Step 1 ok");
    let (cross2, acc2) = engine
        .execute_step2_recursive_folding_step(
            2,
            desc1.folded_accumulator_state,
            manifest2,
            &[0xA2u8; 32],
        )
        .expect("Round 2 Step 2 ok");
    let desc2 = engine
        .execute_step3_synthesize_master_snark_and_latch(
            2,
            2,
            leaves_r2.len() as u16,
            manifest2,
            cross2,
            acc2,
            90_000,
        )
        .expect("Round 2 Step 3 ok");

    assert_eq!(desc2.aggregation_epoch_round, 2);
    assert_eq!(engine.current_round(), 2);
    assert_ne!(desc1.master_snark_proof_root, desc2.master_snark_proof_root);
    assert!(engine.verify_recursive_descriptor(&desc2).is_ok());
}

#[test]
fn integration_stage97_recursive_proof_tampered_mac_and_bit_flip() {
    let auth_key = [0x8Du8; 32];
    let agg_node = HgeiV3([0x44u8; 32]);
    let engine = RecursiveProofAggregationEngine::new(agg_node, auth_key);

    let proofs = vec![[0x0Au8; 32], [0x0Bu8; 32]];
    let manifest = engine
        .execute_step1_accumulate_sub_proofs(1, &proofs)
        .expect("Step 1");
    let (cross, acc) = engine
        .execute_step2_recursive_folding_step(1, [0u8; 32], manifest, &[0x33u8; 32])
        .expect("Step 2");
    let desc = engine
        .execute_step3_synthesize_master_snark_and_latch(
            1,
            1,
            proofs.len() as u16,
            manifest,
            cross,
            acc,
            15_000,
        )
        .expect("Step 3");

    let mut raw = desc.to_bytes();
    assert_eq!(raw.len(), RECURSIVE_PROOF_WIRE_LEN);

    // Bit flip at offset 12 (aggregation_epoch_round)
    raw[12] ^= 0x01;
    let tampered =
        RecursiveProofAggregationDescriptor::from_bytes(&raw).expect("Parses wire format");
    assert_eq!(
        tampered.verify_mac(&auth_key),
        Err(RecursiveProofError::MacVerificationFailed)
    );

    // Corrupted magic
    raw[0] = 0x00;
    assert_eq!(
        RecursiveProofAggregationDescriptor::from_bytes(&raw),
        Err(RecursiveProofError::InvalidMagic)
    );
}

#[test]
fn integration_stage97_recursive_proof_latency_slo_and_regression_enforcement() {
    let auth_key = [0x9Eu8; 32];
    let agg_node = HgeiV3([0x55u8; 32]);
    let engine = RecursiveProofAggregationEngine::new(agg_node, auth_key);

    let proofs = vec![[0x01u8; 32], [0x02u8; 32]];
    let manifest = engine
        .execute_step1_accumulate_sub_proofs(5, &proofs)
        .expect("Step 1");
    let (cross, acc) = engine
        .execute_step2_recursive_folding_step(5, [0u8; 32], manifest, &[0x44u8; 32])
        .expect("Step 2");
    let desc = engine
        .execute_step3_synthesize_master_snark_and_latch(
            5,
            1,
            proofs.len() as u16,
            manifest,
            cross,
            acc,
            20_000,
        )
        .expect("Step 3 ok");

    assert_eq!(engine.current_round(), 5);
    assert!(desc.execution_latency_ns <= MAX_AGGREGATION_LATENCY_NS);

    // Non-monotonic round progression (round 5 again, and round 4) rejected
    let reg1 = engine.execute_step1_accumulate_sub_proofs(5, &proofs);
    assert_eq!(
        reg1,
        Err(RecursiveProofError::InvalidRoundProgression {
            previous: 5,
            attempted: 5,
        })
    );

    let reg2 = engine.execute_step1_accumulate_sub_proofs(4, &proofs);
    assert_eq!(
        reg2,
        Err(RecursiveProofError::InvalidRoundProgression {
            previous: 5,
            attempted: 4,
        })
    );

    // Forward progression (round 6) succeeds
    let fwd = engine.execute_step1_accumulate_sub_proofs(6, &proofs);
    assert!(fwd.is_ok());
}
