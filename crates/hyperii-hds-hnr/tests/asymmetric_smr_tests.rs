#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::asymmetric_smr::{
    AsymmetricSmrDescriptor, AsymmetricSmrEngine, AsymmetricSmrError, ASYMMETRIC_SMR_WIRE_LEN,
    MAX_SMR_LATENCY_NS,
};

#[test]
fn integration_stage95_asymmetric_smr_multi_round_consensus() {
    let auth_key = [0x7Bu8; 32];
    let leader = HgeiV3([0xAAu8; 32]);
    let engine = AsymmetricSmrEngine::new(leader, auth_key);

    let val1 = (HgeiV3([0x10u8; 32]), 3500u16, [0x11u8; 32]);
    let val2 = (HgeiV3([0x20u8; 32]), 4000u16, [0x21u8; 32]);
    let val3 = (HgeiV3([0x30u8; 32]), 2500u16, [0x31u8; 32]);

    // Round 1
    let txs_r1 = vec![&b"tx:payment:100"[..], &b"tx:deploy:contract"[..]];
    let (p1, b1) = engine
        .execute_step1_dag_certificate_generation(1, &[], &txs_r1)
        .expect("Round 1 Step 1 ok");
    let (q1, w1) = engine
        .execute_step2_asymmetric_quorum_voting(1, &b1, &[val1, val2])
        .expect("Round 1 Step 2 ok");
    assert_eq!(w1, 7500);

    let desc1 = engine
        .execute_step3_linear_commit_and_latch(
            1,
            5001,
            txs_r1.len() as u32,
            p1,
            b1,
            q1,
            w1,
            b"state_r1_diff",
        )
        .expect("Round 1 Step 3 ok");

    assert_eq!(desc1.dag_round_sequence, 1);
    assert!(engine.verify_consensus_descriptor(&desc1).is_ok());

    // Round 2 chaining Round 1 commit as causal parent
    let txs_r2 = vec![&b"tx:invoke:method"[..]];
    let (p2, b2) = engine
        .execute_step1_dag_certificate_generation(2, &[desc1.state_commit_hash], &txs_r2)
        .expect("Round 2 Step 1 ok");
    let (q2_ok, w2_ok) = engine
        .execute_step2_asymmetric_quorum_voting(2, &b2, &[val1, val2, val3])
        .expect("Round 2 Step 2 with 3 vals ok");
    assert_eq!(w2_ok, 10000);

    let desc2 = engine
        .execute_step3_linear_commit_and_latch(
            2,
            5002,
            txs_r2.len() as u32,
            p2,
            b2,
            q2_ok,
            w2_ok,
            b"state_r2_diff",
        )
        .expect("Round 2 Step 3 ok");

    assert_eq!(desc2.dag_round_sequence, 2);
    assert_eq!(engine.current_round(), 2);
    assert_ne!(desc1.state_commit_hash, desc2.state_commit_hash);
    assert!(engine.verify_consensus_descriptor(&desc2).is_ok());
}

#[test]
fn integration_stage95_asymmetric_smr_tampered_mac_and_bit_flip() {
    let auth_key = [0x88u8; 32];
    let leader = HgeiV3([0xBBu8; 32]);
    let engine = AsymmetricSmrEngine::new(leader, auth_key);

    let txs = vec![&b"tx:transfer:alice->carol"[..]];
    let (p, b) = engine
        .execute_step1_dag_certificate_generation(1, &[], &txs)
        .expect("Step 1");
    let val = (HgeiV3([0x01u8; 32]), 7000u16, [0x09u8; 32]);
    let (q, w) = engine
        .execute_step2_asymmetric_quorum_voting(1, &b, &[val])
        .expect("Step 2");
    let desc = engine
        .execute_step3_linear_commit_and_latch(1, 10, 1, p, b, q, w, b"diff")
        .expect("Step 3");

    let mut raw = desc.to_bytes();
    assert_eq!(raw.len(), ASYMMETRIC_SMR_WIRE_LEN);

    // Bit flip at offset 10 (inside dag_round_sequence)
    raw[10] ^= 0x01;
    let tampered_desc = AsymmetricSmrDescriptor::from_bytes(&raw).expect("Parses wire format");
    assert_eq!(
        tampered_desc.verify_mac(&auth_key),
        Err(AsymmetricSmrError::MacVerificationFailed)
    );

    // Bit flip in magic
    raw[0] ^= 0xFF;
    assert_eq!(
        AsymmetricSmrDescriptor::from_bytes(&raw),
        Err(AsymmetricSmrError::InvalidMagic)
    );
}

#[test]
fn integration_stage95_asymmetric_smr_latency_slo_and_regression_enforcement() {
    let auth_key = [0x99u8; 32];
    let leader = HgeiV3([0xCCu8; 32]);
    let engine = AsymmetricSmrEngine::new(leader, auth_key);

    let txs = vec![&b"tx:batch:1"[..]];
    let parent = [0xEEu8; 32];
    let (p, b) = engine
        .execute_step1_dag_certificate_generation(10, &[parent], &txs)
        .expect("Step 1");
    let val = (HgeiV3([0x01u8; 32]), 8000u16, [0x09u8; 32]);
    let (q, w) = engine
        .execute_step2_asymmetric_quorum_voting(10, &b, &[val])
        .expect("Step 2");
    let desc = engine
        .execute_step3_linear_commit_and_latch(10, 100, 1, p, b, q, w, b"diff")
        .expect("Step 3");

    assert_eq!(engine.current_round(), 10);
    assert!(desc.execution_latency_ns <= MAX_SMR_LATENCY_NS);

    // Attempting round 10 again (regression) fails
    let reg1 = engine.execute_step1_dag_certificate_generation(10, &[parent], &txs);
    assert_eq!(
        reg1,
        Err(AsymmetricSmrError::InvalidRoundProgression {
            previous: 10,
            attempted: 10,
        })
    );

    // Attempting round 9 (backwards) fails
    let reg2 = engine.execute_step1_dag_certificate_generation(9, &[parent], &txs);
    assert_eq!(
        reg2,
        Err(AsymmetricSmrError::InvalidRoundProgression {
            previous: 10,
            attempted: 9,
        })
    );

    // Round 11 (forward progression) succeeds
    let ok_fwd =
        engine.execute_step1_dag_certificate_generation(11, &[desc.state_commit_hash], &txs);
    assert!(ok_fwd.is_ok());
}
