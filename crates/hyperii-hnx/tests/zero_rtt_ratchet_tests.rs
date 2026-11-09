#![forbid(unsafe_code)]
//! # Stage 103 Integration Tests: Dynamic 0-RTT Anti-Replay Session Resumption & Strike Ratchet

use hyperii_crypto::HgeiV3;
use hyperii_hnx::zero_rtt_ratchet::{
    ZeroRttError, ZeroRttRatchetEngine, ZeroRttResumptionDescriptor, MAX_ZERO_RTT_LATENCY_NS,
    ZERO_RTT_RESUMPTION_WIRE_LEN,
};
use std::time::Instant;

#[test]
fn integration_stage103_zero_rtt_session_resumption_lifecycle() {
    let mut engine = ZeroRttRatchetEngine::new();
    let client_hgei = HgeiV3([0x33; 32]);
    let server_hgei = HgeiV3([0x44; 32]);
    let ticket_seed = b"hyperii_production_resumption_ticket_seed_001";
    let early_payload = b"GET /v3/accounts/balance HTTP/3.0\r\nHost: node.hyperii\r\n";
    let client_nonce = [0x99u8; 16];

    let start = Instant::now();

    // Step 1: Issue ticket & strike register check
    let ticket_hash = engine
        .execute_step1_issue_session_ticket(ticket_seed, 7200, 42)
        .expect("step 1 ticket issue");

    // Step 2: Bind early data & derive ratchet key
    let (early_digest, ratchet_key) = engine
        .execute_step2_bind_early_data(&ticket_hash, early_payload, &client_nonce)
        .expect("step 2 early data binding");

    // Step 3: Latch ratchet into strike register & emit descriptor
    let desc = engine
        .execute_step3_activate_session_ratchet(
            client_hgei,
            server_hgei,
            ticket_hash,
            early_digest,
            ratchet_key,
            early_payload.len() as u16,
            1,
            42,
            7200,
            start,
        )
        .expect("step 3 ratchet activation");

    assert_eq!(desc.early_data_len, early_payload.len() as u16);
    assert_eq!(desc.resumption_epoch, 1);
    assert_eq!(desc.strike_register_bucket, 42);
    assert_eq!(desc.ticket_lifetime_secs, 7200);
    assert!(desc.execution_latency_ns < MAX_ZERO_RTT_LATENCY_NS);

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), ZERO_RTT_RESUMPTION_WIRE_LEN);

    let decoded = ZeroRttResumptionDescriptor::from_bytes(&wire).expect("decode wire");
    assert_eq!(desc, decoded);

    // Replay attack must be detected and rejected immediately
    let replay_err = engine.execute_step1_issue_session_ticket(ticket_seed, 7200, 42);
    assert!(matches!(
        replay_err,
        Err(ZeroRttError::ReplayDetected { .. })
    ));
}

#[test]
fn integration_stage103_zero_rtt_16_point_tamper_matrix() {
    let mut engine = ZeroRttRatchetEngine::new();
    let client_hgei = HgeiV3([0x12; 32]);
    let server_hgei = HgeiV3([0x34; 32]);
    let start = Instant::now();

    let ticket_hash = engine
        .execute_step1_issue_session_ticket(b"tamper_test_seed", 3600, 10)
        .unwrap();
    let (early_digest, ratchet_key) = engine
        .execute_step2_bind_early_data(&ticket_hash, b"important early transaction", &[0x55; 16])
        .unwrap();
    let desc = engine
        .execute_step3_activate_session_ratchet(
            client_hgei,
            server_hgei,
            ticket_hash,
            early_digest,
            ratchet_key,
            27,
            1,
            10,
            3600,
            start,
        )
        .unwrap();

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), ZERO_RTT_RESUMPTION_WIRE_LEN);

    // 16-point single-bit flip tamper sweep across all fields
    let tamper_offsets = [
        0, 3, 4, 5, 7, 11, 15, 23, 31, 45, 75, 110, 140, 170, 190, 207,
    ];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x80;
        let res = ZeroRttResumptionDescriptor::from_bytes(&tampered);
        assert!(
            res.is_err(),
            "Offset {offset} must fail validation upon single-bit tamper"
        );
    }
}

#[test]
fn integration_stage103_zero_rtt_latency_slo_and_regression_enforcement() {
    let mut engine = ZeroRttRatchetEngine::new();
    let client_hgei = HgeiV3([0xAA; 32]);
    let server_hgei = HgeiV3([0xBB; 32]);

    // Initial session
    let t1 = engine
        .execute_step1_issue_session_ticket(b"ticket_1", 3600, 1)
        .unwrap();
    let (d1, k1) = engine
        .execute_step2_bind_early_data(&t1, b"payload1", &[0x01; 16])
        .unwrap();
    let desc1 = engine
        .execute_step3_activate_session_ratchet(
            client_hgei,
            server_hgei,
            t1,
            d1,
            k1,
            8,
            10,
            1,
            3600,
            Instant::now(),
        )
        .expect("activate epoch 10");
    assert_eq!(desc1.resumption_epoch, 10);

    // Stalled epoch (10 -> 10) must fail
    let t2 = engine
        .execute_step1_issue_session_ticket(b"ticket_2", 3600, 2)
        .unwrap();
    let (d2, k2) = engine
        .execute_step2_bind_early_data(&t2, b"payload2", &[0x02; 16])
        .unwrap();
    let stall = engine.execute_step3_activate_session_ratchet(
        client_hgei,
        server_hgei,
        t2,
        d2,
        k2,
        8,
        10,
        2,
        3600,
        Instant::now(),
    );
    assert!(matches!(
        stall,
        Err(ZeroRttError::InvalidEpochProgression { .. })
    ));

    // Regressed epoch (10 -> 9) must fail
    let regression = engine.execute_step3_activate_session_ratchet(
        client_hgei,
        server_hgei,
        t2,
        d2,
        k2,
        8,
        9,
        2,
        3600,
        Instant::now(),
    );
    assert!(matches!(
        regression,
        Err(ZeroRttError::InvalidEpochProgression { .. })
    ));

    // Valid advancement (10 -> 11) must succeed
    let advance = engine.execute_step3_activate_session_ratchet(
        client_hgei,
        server_hgei,
        t2,
        d2,
        k2,
        8,
        11,
        2,
        3600,
        Instant::now(),
    );
    assert!(advance.is_ok());
}
