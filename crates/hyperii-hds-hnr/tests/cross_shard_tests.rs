#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::cross_shard::{
    CrossShardError, CrossShardSettlementDescriptor, CrossShardSettlementEngine, ShardPrepareVote,
    CROSS_SHARD_MAGIC, CROSS_SHARD_WIRE_LEN, FLAG_FROST_COORDINATED, FLAG_SETTLEMENT_COMMITTED,
    FLAG_SHARDS_PREPARED, FLAG_VECTOR_LOCKED, MAX_SETTLEMENT_LATENCY_NS,
};

#[test]
fn integration_stage88_cross_shard_descriptor_codec_and_tamper() {
    let auth_key = [0x5Eu8; 32];
    let coordinator = HgeiV3([0xC1u8; 32]);
    let engine = CrossShardSettlementEngine::new(auth_key, coordinator);

    let votes = vec![
        ShardPrepareVote {
            shard_id: 1,
            shard_hgei: HgeiV3([0x11; 32]),
            vote_prepared: true,
            pre_state_root: [0x21; 32],
            post_state_root: [0x22; 32],
            fencing_token: 1001,
            lock_digest: [0x31; 32],
        },
        ShardPrepareVote {
            shard_id: 2,
            shard_hgei: HgeiV3([0x12; 32]),
            vote_prepared: true,
            pre_state_root: [0x41; 32],
            post_state_root: [0x42; 32],
            fencing_token: 1002,
            lock_digest: [0x51; 32],
        },
    ];

    let shares = vec![[0x91u8; 32], [0x92u8; 32]];
    let tx_uuid = [0x77u8; 16];
    let epoch_ns = 1_720_000_333_000_000_000;
    let latency_ns = 3_150_000; // 3.15 ms < 15.0 ms SLO

    let desc = engine
        .run_full_cross_shard_settlement(1, 0, &votes, &shares, tx_uuid, epoch_ns, latency_ns)
        .expect("settlement");

    let wire = desc.encode();
    assert_eq!(wire.len(), CROSS_SHARD_WIRE_LEN);
    assert_eq!(&wire[0..4], &CROSS_SHARD_MAGIC);
    assert_eq!(desc.magic, CROSS_SHARD_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_SHARDS_PREPARED
            | FLAG_FROST_COORDINATED
            | FLAG_VECTOR_LOCKED
            | FLAG_SETTLEMENT_COMMITTED
    );
    assert_eq!(desc.participant_shard_count, 2);
    assert_eq!(desc.settlement_sequence, 1);
    assert_eq!(desc.execution_latency_ns, 3_150_000);
    assert_eq!(desc.coordinator_hgei, coordinator);

    assert!(desc.verify_mac(&auth_key));
    let decoded = CrossShardSettlementDescriptor::decode(&wire).expect("decode");
    assert_eq!(decoded, desc);

    // 16-point tamper rejection sweep
    let tamper_points = [0, 1, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 207];
    for &pt in &tamper_points {
        let mut tampered = wire;
        tampered[pt] ^= 0x01;
        if let Ok(t_desc) = CrossShardSettlementDescriptor::decode(&tampered) {
            assert!(
                !t_desc.verify_mac(&auth_key),
                "Tampered byte at index {pt} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage88_vector_prepare_and_frost_atomic_settlement() {
    let auth_key = [0x6Fu8; 32];
    let coordinator = HgeiV3([0xC2u8; 32]);
    let engine = CrossShardSettlementEngine::new(auth_key, coordinator);

    let votes = vec![
        ShardPrepareVote {
            shard_id: 100,
            shard_hgei: HgeiV3([0xA1; 32]),
            vote_prepared: true,
            pre_state_root: [0xB1; 32],
            post_state_root: [0xC1; 32],
            fencing_token: 2001,
            lock_digest: [0xD1; 32],
        },
        ShardPrepareVote {
            shard_id: 200,
            shard_hgei: HgeiV3([0xA2; 32]),
            vote_prepared: true,
            pre_state_root: [0xB2; 32],
            post_state_root: [0xC2; 32],
            fencing_token: 2002,
            lock_digest: [0xD2; 32],
        },
        ShardPrepareVote {
            shard_id: 300,
            shard_hgei: HgeiV3([0xA3; 32]),
            vote_prepared: true,
            pre_state_root: [0xB3; 32],
            post_state_root: [0xC3; 32],
            fencing_token: 2003,
            lock_digest: [0xD3; 32],
        },
    ];

    // Step 1: Vector Prepare
    let lock_root = engine
        .execute_step1_cryptographic_vector_prepare(&votes)
        .expect("step 1");
    assert_ne!(lock_root, [0u8; 32]);

    // Step 2: FROST threshold (3 shards -> threshold 3)
    let shares = vec![[0xF1; 32], [0xF2; 32], [0xF3; 32]];
    let frost_root = engine
        .execute_step2_frost_threshold_settlement(3, &shares)
        .expect("step 2");
    assert_ne!(frost_root, [0u8; 32]);

    // Step 3: State Latch
    let (orig, dest) = engine
        .execute_step3_atomic_state_latch(votes[0].post_state_root, votes[2].post_state_root)
        .expect("step 3");
    assert_eq!(orig, [0xC1; 32]);
    assert_eq!(dest, [0xC3; 32]);
}

#[test]
fn integration_stage88_deadlock_immunity_and_latency_slo_enforcement() {
    let auth_key = [0x70u8; 32];
    let coordinator = HgeiV3([0xC3u8; 32]);
    let engine = CrossShardSettlementEngine::new(auth_key, coordinator);

    let votes = vec![
        ShardPrepareVote {
            shard_id: 1,
            shard_hgei: HgeiV3([0x01; 32]),
            vote_prepared: true,
            pre_state_root: [0x11; 32],
            post_state_root: [0x12; 32],
            fencing_token: 50,
            lock_digest: [0x13; 32],
        },
        ShardPrepareVote {
            shard_id: 2,
            shard_hgei: HgeiV3([0x02; 32]),
            vote_prepared: true,
            pre_state_root: [0x21; 32],
            post_state_root: [0x22; 32],
            fencing_token: 51,
            lock_digest: [0x23; 32],
        },
    ];
    let shares = vec![[0x31; 32], [0x32; 32]];

    // Latency SLO violation (15.5ms > 15.0ms)
    let slo_err = engine.run_full_cross_shard_settlement(
        5,
        4,
        &votes,
        &shares,
        [0x99; 16],
        1000,
        MAX_SETTLEMENT_LATENCY_NS + 500_000,
    );
    assert_eq!(
        slo_err,
        Err(CrossShardError::SettlementLatencySloViolated {
            latency_ns: MAX_SETTLEMENT_LATENCY_NS + 500_000,
            max_ns: MAX_SETTLEMENT_LATENCY_NS,
        })
    );

    // Sequence regression (4 <= 4)
    let seq_err =
        engine.run_full_cross_shard_settlement(4, 4, &votes, &shares, [0x99; 16], 1000, 2_500_000);
    assert_eq!(
        seq_err,
        Err(CrossShardError::InvalidSequenceProgression {
            previous: 4,
            attempted: 4
        })
    );

    // Valid progression (5 > 4, 3.2 ms < 15.0 ms)
    let valid_desc =
        engine.run_full_cross_shard_settlement(5, 4, &votes, &shares, [0x99; 16], 1000, 3_200_000);
    assert!(valid_desc.is_ok());
}
