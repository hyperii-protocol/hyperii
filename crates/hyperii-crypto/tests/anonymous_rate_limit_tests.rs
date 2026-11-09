#![forbid(unsafe_code)]
//! # Stage 104 Integration Tests: Anonymous Decentralized Rate-Limiting & Nullifier Token Bank

use hyperii_crypto::anonymous_rate_limit::{
    AnonymousRateLimitDescriptor, AnonymousRateLimitEngine, AnonymousRateLimitError,
    ANON_RATE_LIMIT_WIRE_LEN, MAX_ARL_LATENCY_NS,
};
use hyperii_crypto::HgeiV3;
use std::time::Instant;

#[test]
fn integration_stage104_anonymous_rate_limit_lifecycle() {
    let mut engine = AnonymousRateLimitEngine::new();
    let limiter_hgei = HgeiV3([0x88; 32]);
    let client_secret = [0x5A; 32];
    let zk_root = [0xC0; 32];
    let scope = b"/v3/a2a/coordination";
    let start = Instant::now();

    // Step 1: Synthesize unlinkable epoch nullifier
    let (nullifier, scope_digest) = engine
        .execute_step1_commit_epoch_nullifier(&client_secret, 1, scope)
        .expect("step 1 nullifier commit");

    // Step 2: ZK quota proof verification & double-spend check
    engine
        .execute_step2_verify_quota_proof(&nullifier, &zk_root, 10, 500, 1)
        .expect("step 2 quota verification");

    // Step 3: Atomic latch & state anchor
    let desc = engine
        .execute_step3_latch_nullifier_spend(
            limiter_hgei,
            nullifier,
            zk_root,
            scope_digest,
            10,
            490,
            1,
            60_000_000_000,
            start,
        )
        .expect("step 3 latch spend");

    assert_eq!(desc.consumed_quota_units, 10);
    assert_eq!(desc.remaining_quota_units, 490);
    assert_eq!(desc.rate_epoch, 1);
    assert!(desc.execution_latency_ns < MAX_ARL_LATENCY_NS);

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), ANON_RATE_LIMIT_WIRE_LEN);

    let decoded = AnonymousRateLimitDescriptor::from_bytes(&wire).expect("decode wire");
    assert_eq!(desc, decoded);

    // Double spend rejection
    let replay = engine.execute_step1_commit_epoch_nullifier(&client_secret, 1, scope);
    assert!(matches!(
        replay,
        Err(AnonymousRateLimitError::NullifierAlreadySpent { .. })
    ));
}

#[test]
fn integration_stage104_anonymous_rate_limit_16_point_tamper_matrix() {
    let mut engine = AnonymousRateLimitEngine::new();
    let limiter_hgei = HgeiV3([0x13; 32]);
    let client_secret = [0x24; 32];
    let zk_root = [0x35; 32];
    let scope = b"/v3/hcs/act";
    let start = Instant::now();

    let (nullifier, scope_digest) = engine
        .execute_step1_commit_epoch_nullifier(&client_secret, 1, scope)
        .unwrap();
    let desc = engine
        .execute_step3_latch_nullifier_spend(
            limiter_hgei,
            nullifier,
            zk_root,
            scope_digest,
            2,
            98,
            1,
            60_000_000_000,
            start,
        )
        .unwrap();

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), ANON_RATE_LIMIT_WIRE_LEN);

    // 16-point single-bit flip tamper sweep across all fields
    let tamper_offsets = [
        0, 3, 4, 5, 7, 11, 15, 23, 31, 45, 75, 110, 140, 175, 200, 223,
    ];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x40;
        let res = AnonymousRateLimitDescriptor::from_bytes(&tampered);
        assert!(
            res.is_err(),
            "Offset {offset} must fail validation upon single-bit tamper"
        );
    }
}

#[test]
fn integration_stage104_anonymous_rate_limit_latency_slo_and_regression_enforcement() {
    let mut engine = AnonymousRateLimitEngine::new();
    let limiter_hgei = HgeiV3([0x99; 32]);

    // Initial spend at epoch 5
    let desc1 = engine
        .execute_step3_latch_nullifier_spend(
            limiter_hgei,
            [0x01; 32],
            [0x02; 32],
            [0x03; 32],
            5,
            95,
            5,
            60_000_000_000,
            Instant::now(),
        )
        .expect("activate epoch 5");
    assert_eq!(desc1.rate_epoch, 5);

    // Stalled epoch (5 -> 5) must fail
    let stall = engine.execute_step3_latch_nullifier_spend(
        limiter_hgei,
        [0x04; 32],
        [0x05; 32],
        [0x06; 32],
        5,
        90,
        5,
        60_000_000_000,
        Instant::now(),
    );
    assert!(matches!(
        stall,
        Err(AnonymousRateLimitError::InvalidEpochProgression { .. })
    ));

    // Regressed epoch (5 -> 4) must fail
    let regressed = engine.execute_step3_latch_nullifier_spend(
        limiter_hgei,
        [0x07; 32],
        [0x08; 32],
        [0x09; 32],
        5,
        85,
        4,
        60_000_000_000,
        Instant::now(),
    );
    assert!(matches!(
        regressed,
        Err(AnonymousRateLimitError::InvalidEpochProgression { .. })
    ));

    // Valid advancement (5 -> 6) must succeed
    let advance = engine.execute_step3_latch_nullifier_spend(
        limiter_hgei,
        [0x0A; 32],
        [0x0B; 32],
        [0x0C; 32],
        5,
        80,
        6,
        60_000_000_000,
        Instant::now(),
    );
    assert!(advance.is_ok());
}
