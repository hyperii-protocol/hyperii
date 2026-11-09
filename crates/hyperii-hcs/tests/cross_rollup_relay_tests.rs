#![forbid(unsafe_code)]
//! Integration tests for Stage 109: Universal Zero-Knowledge Cross-Rollup State Relaying

use hyperii_crypto::HgeiV3;
use hyperii_hcs::{
    CrossRollupError, CrossRollupRelayDescriptor, CrossRollupRelayEngine, CROSS_ROLLUP_MAGIC,
    CROSS_ROLLUP_WIRE_LEN, FLAG_CROSS_ROLLUP_SETTLEMENT_LATCHED, FLAG_SOURCE_BATCH_COMMITTED,
    FLAG_STATE_TRANSITION_PROVED, FLAG_ZK_INCLUSION_VERIFIED, MAX_CROSS_ROLLUP_LATENCY_NS,
};
use std::time::{Duration, Instant};

#[test]
fn integration_stage109_cross_rollup_relay_lifecycle() {
    let base_root = [0x21u8; 32];
    let mut engine = CrossRollupRelayEngine::new(base_root);
    assert_eq!(engine.current_sequence, 0);
    assert_eq!(engine.current_state_root, base_root);

    let relayer = HgeiV3([0x33u8; 32]);
    let source_id = 1001u32;
    let dest_id = 2002u32;
    let block_height = 88_000u64;

    // Step 1: Commit source rollup batch
    let batch_txs: [&[u8]; 3] = [
        b"xcall: bridge_tokens(token_wbtc, 2_000_000, recipient_bob)",
        b"xcall: update_dao_vote(proposal_99, vote_aye)",
        b"xcall: relay_oracle_feed(pair_sol_usd, 18550)",
    ];
    let source_root = engine
        .execute_step1_commit_source_rollup_batch(source_id, block_height, &batch_txs)
        .expect("step 1 batch commit must succeed");
    assert_ne!(source_root, [0u8; 32]);

    // Step 2: Verify ZK inclusion proof
    let message_payload = b"xcall: bridge_tokens(token_wbtc, 2_000_000, recipient_bob)";
    let zk_proof = b"snark_groth16_halo2_circuit_inclusion_proof_0x88aabbccdd";
    let (payload_digest, zk_root) = engine
        .execute_step2_verify_zk_inclusion_proof(&source_root, message_payload, zk_proof)
        .expect("step 2 zk verify must succeed");

    assert_ne!(payload_digest, [0u8; 32]);
    assert_ne!(zk_root, [0u8; 32]);

    // Step 3: Latch destination state
    let start_time = Instant::now();
    let desc = engine
        .execute_step3_latch_destination_state(
            relayer,
            source_id,
            dest_id,
            block_height,
            source_root,
            zk_root,
            payload_digest,
            message_payload.len() as u16,
            1,
            start_time,
        )
        .expect("step 3 latch must succeed");

    assert_eq!(desc.magic, CROSS_ROLLUP_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_SOURCE_BATCH_COMMITTED
            | FLAG_ZK_INCLUSION_VERIFIED
            | FLAG_STATE_TRANSITION_PROVED
            | FLAG_CROSS_ROLLUP_SETTLEMENT_LATCHED
    );
    assert_eq!(desc.source_rollup_id, source_id);
    assert_eq!(desc.destination_rollup_id, dest_id);
    assert_eq!(desc.block_height, block_height);
    assert_eq!(desc.relay_sequence, 1);
    assert_eq!(desc.relayer_hgei, relayer);
    assert_eq!(desc.source_state_root, source_root);
    assert_eq!(desc.zk_inclusion_proof_root, zk_root);
    assert_eq!(desc.message_payload_digest, payload_digest);
    assert_eq!(desc.message_payload_len, message_payload.len() as u16);
    assert_ne!(desc.destination_state_root, [0u8; 32]);
    assert_eq!(engine.current_sequence, 1);
    assert_eq!(engine.current_state_root, desc.destination_state_root);

    // Continuous relay sequence 2
    let message_payload_2 = b"xcall: update_dao_vote(proposal_99, vote_aye)";
    let zk_proof_2 = b"snark_halo2_proof_batch_2_0x1122334455";
    let (pvd_2, zk_2) = engine
        .execute_step2_verify_zk_inclusion_proof(&source_root, message_payload_2, zk_proof_2)
        .expect("step 2 seq 2 must succeed");

    let desc_2 = engine
        .execute_step3_latch_destination_state(
            relayer,
            source_id,
            dest_id,
            block_height + 1,
            source_root,
            zk_2,
            pvd_2,
            message_payload_2.len() as u16,
            2,
            Instant::now(),
        )
        .expect("step 3 seq 2 must succeed");

    assert_eq!(desc_2.relay_sequence, 2);
    assert_eq!(engine.current_sequence, 2);
    assert_ne!(desc_2.destination_state_root, desc.destination_state_root);
}

#[test]
fn integration_stage109_cross_rollup_relay_16_point_tamper_matrix() {
    let mut engine = CrossRollupRelayEngine::new([0x77u8; 32]);
    let relayer = HgeiV3([0x88u8; 32]);
    let source_root = [0x55u8; 32];
    let zk_root = [0x66u8; 32];
    let pvd = [0x77u8; 32];

    let desc = engine
        .execute_step3_latch_destination_state(
            relayer,
            100,
            200,
            5000,
            source_root,
            zk_root,
            pvd,
            64,
            1,
            Instant::now(),
        )
        .expect("baseline latch must succeed");

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), CROSS_ROLLUP_WIRE_LEN);

    // Baseline validation must succeed
    assert!(CrossRollupRelayDescriptor::from_wire_bytes(&wire).is_ok());

    // 16-point single-bit flip tamper sweep across the 240-byte wire descriptor
    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        7,   // message_payload_len[1]
        11,  // relay_sequence[3]
        15,  // source_rollup_id[3]
        19,  // destination_rollup_id[3]
        27,  // block_height[7]
        35,  // execution_latency_ns[7]
        50,  // relayer_hgei[14]
        80,  // source_state_root[12]
        115, // zk_inclusion_proof_root[15]
        145, // message_payload_digest[13]
        180, // destination_state_root[16]
        239, // mac[31]
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x01; // single-bit flip
        let res = CrossRollupRelayDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at wire offset {} MUST be cryptographically rejected",
            offset
        );
    }
}

#[test]
fn integration_stage109_cross_rollup_relay_latency_slo_and_regression_enforcement() {
    let mut engine = CrossRollupRelayEngine::new([0x33u8; 32]);
    let relayer = HgeiV3([0x44u8; 32]);
    let source_root = [0x11u8; 32];
    let zk_root = [0x22u8; 32];
    let pvd = [0x33u8; 32];

    // Latch sequence 5
    let res = engine.execute_step3_latch_destination_state(
        relayer,
        10,
        20,
        1000,
        source_root,
        zk_root,
        pvd,
        32,
        5,
        Instant::now(),
    );
    assert!(res.is_ok());

    // Sequence regression rejection: sequence 5 attempted again
    let reg_res_equal = engine.execute_step3_latch_destination_state(
        relayer,
        10,
        20,
        1001,
        source_root,
        zk_root,
        pvd,
        32,
        5,
        Instant::now(),
    );
    assert_eq!(
        reg_res_equal,
        Err(CrossRollupError::InvalidSequenceProgression {
            previous: 5,
            attempted: 5,
        })
    );

    // Sequence regression rejection: sequence 3 attempted
    let reg_res_lower = engine.execute_step3_latch_destination_state(
        relayer,
        10,
        20,
        1002,
        source_root,
        zk_root,
        pvd,
        32,
        3,
        Instant::now(),
    );
    assert!(matches!(
        reg_res_lower,
        Err(CrossRollupError::InvalidSequenceProgression { .. })
    ));

    // Identical rollup ids rejection
    let res_identical = engine.execute_step3_latch_destination_state(
        relayer,
        99,
        99,
        1003,
        source_root,
        zk_root,
        pvd,
        32,
        6,
        Instant::now(),
    );
    assert_eq!(
        res_identical,
        Err(CrossRollupError::IdenticalRollupIds {
            source: 99,
            destination: 99,
        })
    );

    // Zero block height rejection
    let res_zero_blk = engine.execute_step3_latch_destination_state(
        relayer,
        10,
        20,
        0,
        source_root,
        zk_root,
        pvd,
        32,
        6,
        Instant::now(),
    );
    assert_eq!(res_zero_blk, Err(CrossRollupError::ZeroBlockHeight));

    // Zero payload length rejection
    let res_zero_len = engine.execute_step3_latch_destination_state(
        relayer,
        10,
        20,
        1004,
        source_root,
        zk_root,
        pvd,
        0,
        6,
        Instant::now(),
    );
    assert_eq!(res_zero_len, Err(CrossRollupError::EmptyMessagePayload));

    // Latency SLO violation rejection (> 10.0 ms)
    let simulated_past_start = Instant::now()
        .checked_sub(Duration::from_millis(25))
        .expect("subtraction of 25ms should succeed");

    let slo_res = engine.execute_step3_latch_destination_state(
        relayer,
        10,
        20,
        1005,
        source_root,
        zk_root,
        pvd,
        32,
        6,
        simulated_past_start,
    );

    match slo_res {
        Err(CrossRollupError::LatencySloExceeded { elapsed_ns, max_ns }) => {
            assert!(elapsed_ns >= 25_000_000);
            assert_eq!(max_ns, MAX_CROSS_ROLLUP_LATENCY_NS);
        }
        _ => panic!("Expected LatencySloExceeded when simulated elapsed time is 25ms"),
    }
}
