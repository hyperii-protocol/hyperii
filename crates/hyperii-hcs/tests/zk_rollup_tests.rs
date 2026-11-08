#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::zk_rollup::{
    ZkRollupEngine, ZkRollupError, ZkRollupStateDescriptor, FLAG_FRAUD_PROOF_LATCHED,
    FLAG_ROLLUP_COMMITTED, FLAG_ROLLUP_FINALIZED, FLAG_ZK_BATCH_AGGREGATED, MAX_ROLLUP_LATENCY_NS,
    ZK_ROLLUP_MAGIC, ZK_ROLLUP_WIRE_LEN,
};

#[test]
fn integration_stage85_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let operator = HgeiV3([0x81u8; 32]);
    let engine = ZkRollupEngine::new(auth_key, operator);

    let proofs = vec![[0x0Au8; 32], [0x0Bu8; 32], [0x0Cu8; 32]];
    let deltas = vec![(101, 1000), (102, -500), (103, -500)];
    let pre_state = [0xFEu8; 32];
    let uuid = [0x99u8; 16];
    let challenge_seed = [0x77u8; 32];

    let desc = engine
        .run_full_zk_rollup(
            1,
            0,
            &proofs,
            &deltas,
            pre_state,
            1_800_000,
            1_720_000_111_000_000_000,
            uuid,
            challenge_seed,
        )
        .expect("zk rollup execution");

    let wire = desc.encode();
    assert_eq!(wire.len(), ZK_ROLLUP_WIRE_LEN);
    assert_eq!(&wire[0..4], &ZK_ROLLUP_MAGIC);
    assert_eq!(desc.magic, ZK_ROLLUP_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_ZK_BATCH_AGGREGATED
            | FLAG_ROLLUP_COMMITTED
            | FLAG_FRAUD_PROOF_LATCHED
            | FLAG_ROLLUP_FINALIZED
    );
    assert_eq!(desc.transaction_batch_size, 3);
    assert_eq!(desc.rollup_batch_sequence, 1);
    assert_eq!(desc.rollup_execution_latency_ns, 1_800_000);
    assert_eq!(desc.rollup_operator_hgei, operator);

    assert!(desc.verify_mac(&auth_key));
    let decoded = ZkRollupStateDescriptor::decode(&wire).expect("decode");
    assert_eq!(decoded, desc);

    // 16-point tamper rejection matrix
    let tamper_points = [0, 2, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 207];
    for &pt in &tamper_points {
        let mut tampered = wire;
        tampered[pt] ^= 0x01;
        if let Ok(t_desc) = ZkRollupStateDescriptor::decode(&tampered) {
            assert!(
                !t_desc.verify_mac(&auth_key),
                "Tampered byte at index {pt} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage85_zk_batch_aggregation_and_rollup_throughput() {
    let auth_key = [0x5Bu8; 32];
    let operator = HgeiV3([0x82u8; 32]);
    let engine = ZkRollupEngine::new(auth_key, operator);

    // Large batch of 256 transactions
    let mut proofs = Vec::with_capacity(256);
    let mut deltas = Vec::with_capacity(256);
    for i in 0..256 {
        let mut p = [0u8; 32];
        p[0..2].copy_from_slice(&(i as u16).to_le_bytes());
        proofs.push(p);
        deltas.push((i as u64, if i % 2 == 0 { 50 } else { -50 }));
    }

    let pre_state = [0x33u8; 32];
    let agg_digest = engine
        .execute_step1_zk_batch_aggregation(&proofs)
        .expect("aggregation");
    assert_ne!(agg_digest, [0u8; 32]);

    let post_state = engine
        .execute_step2_rollup_state_transition(pre_state, &deltas, 3_500_000)
        .expect("transition");
    assert_ne!(post_state, pre_state);

    // Complete rollup execution
    let desc = engine
        .run_full_zk_rollup(
            15,
            14,
            &proofs,
            &deltas,
            pre_state,
            3_500_000,
            1_720_000_222_000_000_000,
            [0xAB; 16],
            [0xCD; 32],
        )
        .expect("full rollup");

    assert_eq!(desc.transaction_batch_size, 256);
    assert_eq!(desc.aggregated_zk_proof_digest, agg_digest);
    assert_eq!(desc.post_state_root, post_state);
    assert!(desc.verify_mac(&auth_key));
}

#[test]
fn integration_stage85_fraud_proof_and_challenge_window_invariants() {
    let auth_key = [0x5Cu8; 32];
    let operator = HgeiV3([0x83u8; 32]);
    let engine = ZkRollupEngine::new(auth_key, operator);

    let pre_state = [0x44u8; 32];
    let proofs = vec![[0x01u8; 32]];
    let deltas = vec![(10, 100)];

    // Enforce sequence advancement (10 <= 10 rejected)
    let seq_err = engine.run_full_zk_rollup(
        10, 10, &proofs, &deltas, pre_state, 2_000_000, 1000, [0x01; 16], [0x02; 32],
    );
    assert_eq!(
        seq_err,
        Err(ZkRollupError::InvalidSequenceProgression {
            previous: 10,
            attempted: 10
        })
    );

    // Enforce latency SLO bounds (11ms > 10ms rejected)
    let slo_err = engine.run_full_zk_rollup(
        11, 10, &proofs, &deltas, pre_state, 11_000_000, 1000, [0x01; 16], [0x02; 32],
    );
    assert_eq!(
        slo_err,
        Err(ZkRollupError::ExecutionLatencySloViolated {
            latency_ns: 11_000_000,
            max_ns: MAX_ROLLUP_LATENCY_NS
        })
    );

    // Valid progression (11 > 10, 2ms < 10ms)
    let valid_desc = engine.run_full_zk_rollup(
        11, 10, &proofs, &deltas, pre_state, 2_000_000, 1000, [0x01; 16], [0x02; 32],
    );
    assert!(valid_desc.is_ok());
}
