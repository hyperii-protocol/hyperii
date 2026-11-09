#![forbid(unsafe_code)]
//! Integration tests for Stage 116: Multi-Path Traffic Chaffing & Decoy Bouncing Routing Protocol

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::{
    TrafficChaffDescriptor, TrafficChaffEngine, TrafficChaffError, FLAG_BOUNCE_ROUTE_COMMITTED,
    FLAG_CHAFF_INJECTED, FLAG_CHAFF_SETTLEMENT_LATCHED, FLAG_CONSTANT_RATE_ENFORCED,
    MAX_TRAFFIC_CHAFF_LATENCY_NS, STRATEGY_CONSTANT_FRAME_CHURN, STRATEGY_DECORRELATED_SPLIT,
    STRATEGY_RANDOM_WALK, TRAFFIC_CHAFF_MAGIC, TRAFFIC_CHAFF_WIRE_LEN,
};
use std::time::{Duration, Instant};

#[test]
fn integration_stage116_traffic_chaff_lifecycle() {
    let source = HgeiV3([0x11; 32]);
    let ingress = HgeiV3([0x22; 32]);
    let base_root = [0xAA; 32];
    let mut engine = TrafficChaffEngine::new(source, ingress, 0, base_root)
        .expect("engine initialization must succeed");

    assert_eq!(engine.current_epoch(), 0);
    assert_eq!(engine.current_state_root(), base_root);

    // Step 1: Commit candidate bounce path
    let candidate_hops = vec![HgeiV3([0x31; 32]), HgeiV3([0x32; 32]), HgeiV3([0x33; 32])];
    let bounce_root = engine
        .execute_step1_commit_bounce_path(STRATEGY_RANDOM_WALK, &candidate_hops)
        .expect("step 1 commit bounce path must succeed");
    assert_ne!(bounce_root, [0u8; 32]);

    // Step 2: Inject chaff schedule
    let intervals = [1000u64, 1500, 2000, 1200, 800];
    let schedule_digest = engine
        .execute_step2_inject_chaff_schedule(250, 20_000, &intervals)
        .expect("step 2 inject chaff schedule must succeed");
    assert_ne!(schedule_digest, [0u8; 32]);

    // Step 3: Latch chaff state into epoch 1
    let desc = engine
        .execute_step3_latch_chaff_state(1)
        .expect("step 3 latch state must succeed");

    assert_eq!(desc.magic, TRAFFIC_CHAFF_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_BOUNCE_ROUTE_COMMITTED
            | FLAG_CHAFF_INJECTED
            | FLAG_CONSTANT_RATE_ENFORCED
            | FLAG_CHAFF_SETTLEMENT_LATCHED
    );
    assert_eq!(desc.bouncing_strategy, STRATEGY_RANDOM_WALK);
    assert_eq!(desc.chaff_epoch, 1);
    assert_eq!(desc.bounce_hop_count, 3);
    assert_eq!(desc.dummy_chaff_packet_count, 250);
    assert_eq!(desc.target_isochronous_rate_pps, 20_000);
    assert_eq!(desc.source_router_hgei, source);
    assert_eq!(desc.ingress_mesh_hgei, ingress);
    assert_eq!(desc.bounce_path_merkle_root, bounce_root);
    assert_eq!(desc.chaff_schedule_digest, schedule_digest);
    assert_ne!(desc.post_chaff_state_root, [0u8; 32]);
    assert_eq!(desc.reserved, [0u8; 12]);
    assert!(desc.verify_mac().is_ok());

    assert_eq!(engine.current_epoch(), 1);
    assert_eq!(engine.current_state_root(), desc.post_chaff_state_root);

    // Continue to epoch 2 with CONSTANT_FRAME_CHURN
    let next_hops = vec![
        HgeiV3([0x41; 32]),
        HgeiV3([0x42; 32]),
        HgeiV3([0x43; 32]),
        HgeiV3([0x44; 32]),
    ];
    let root_2 = engine
        .execute_step1_commit_bounce_path(STRATEGY_CONSTANT_FRAME_CHURN, &next_hops)
        .expect("step 1 epoch 2 must succeed");
    let next_intervals = [500u64, 600, 700];
    let sched_2 = engine
        .execute_step2_inject_chaff_schedule(500, 40_000, &next_intervals)
        .expect("step 2 epoch 2 must succeed");
    let desc_2 = engine
        .execute_step3_latch_chaff_state(2)
        .expect("step 3 epoch 2 must succeed");

    assert_eq!(desc_2.chaff_epoch, 2);
    assert_eq!(desc_2.bounce_hop_count, 4);
    assert_eq!(desc_2.dummy_chaff_packet_count, 500);
    assert_eq!(desc_2.target_isochronous_rate_pps, 40_000);
    assert_eq!(desc_2.bounce_path_merkle_root, root_2);
    assert_eq!(desc_2.chaff_schedule_digest, sched_2);
    assert_ne!(desc_2.post_chaff_state_root, desc.post_chaff_state_root);
    assert_eq!(engine.current_epoch(), 2);
    assert_eq!(engine.current_state_root(), desc_2.post_chaff_state_root);
}

#[test]
fn integration_stage116_traffic_chaff_16_point_tamper_matrix() {
    let source = HgeiV3([0x77; 32]);
    let ingress = HgeiV3([0x88; 32]);
    let mut engine = TrafficChaffEngine::new(source, ingress, 10, [0x55; 32])
        .expect("engine creation must succeed");

    let hops = vec![HgeiV3([0x01; 32]), HgeiV3([0x02; 32])];
    engine
        .execute_step1_commit_bounce_path(STRATEGY_DECORRELATED_SPLIT, &hops)
        .unwrap();
    engine
        .execute_step2_inject_chaff_schedule(100, 5000, &[1000u64])
        .unwrap();
    let desc = engine.execute_step3_latch_chaff_state(11).unwrap();

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), TRAFFIC_CHAFF_WIRE_LEN);

    // Baseline validation must succeed
    assert!(TrafficChaffDescriptor::from_wire_bytes(&wire).is_ok());

    // 16-point single-bit flip tamper sweep across descriptor
    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        7,   // bouncing_strategy[1]
        11,  // chaff_epoch[3]
        15,  // bounce_hop_count[3]
        19,  // dummy_chaff_packet_count[3]
        27,  // target_isochronous_rate_pps[7]
        35,  // execution_latency_ns[7]
        45,  // source_router_hgei[9]
        75,  // ingress_mesh_hgei[7]
        110, // bounce_path_merkle_root[10]
        140, // chaff_schedule_digest[8]
        175, // post_chaff_state_root[11]
        197, // reserved[1]
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x01; // single-bit flip
        let res = TrafficChaffDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at wire offset {} MUST be cryptographically rejected",
            offset
        );
    }

    // Also verify MAC mutation itself is rejected
    let mut tampered_mac = wire;
    tampered_mac[220] ^= 0x01;
    assert_eq!(
        TrafficChaffDescriptor::from_wire_bytes(&tampered_mac).unwrap_err(),
        TrafficChaffError::MacVerificationFailed
    );
}

#[test]
fn integration_stage116_traffic_chaff_latency_slo_and_regression_enforcement() {
    let source = HgeiV3([0xAA; 32]);
    let ingress = HgeiV3([0xBB; 32]);
    let mut engine = TrafficChaffEngine::new(source, ingress, 5, [0x33; 32]).unwrap();

    let hops = vec![HgeiV3([0x10; 32]), HgeiV3([0x20; 32])];
    engine
        .execute_step1_commit_bounce_path(STRATEGY_RANDOM_WALK, &hops)
        .unwrap();
    engine
        .execute_step2_inject_chaff_schedule(50, 2000, &[500u64])
        .unwrap();

    // 1. Monotonic epoch regression test: epoch 5 is <= current (5)
    let reg_res = engine.execute_step3_latch_chaff_state(5);
    assert_eq!(
        reg_res.unwrap_err(),
        TrafficChaffError::InvalidEpochProgression {
            previous: 5,
            attempted: 5,
        }
    );

    // 2. Buffer underflow check
    let short_buffer = [0u8; 120];
    let underflow_res = TrafficChaffDescriptor::from_wire_bytes(&short_buffer);
    assert_eq!(
        underflow_res.unwrap_err(),
        TrafficChaffError::BufferUnderflow {
            required: TRAFFIC_CHAFF_WIRE_LEN,
            actual: 120,
        }
    );

    // 3. Latency SLO exceeded check
    engine.set_start_time(Instant::now() - Duration::from_millis(25));
    let slo_res = engine.execute_step3_latch_chaff_state(6);
    match slo_res {
        Err(TrafficChaffError::LatencySloExceeded { elapsed_ns, max_ns }) => {
            assert!(elapsed_ns >= 25_000_000);
            assert_eq!(max_ns, MAX_TRAFFIC_CHAFF_LATENCY_NS);
        }
        other => panic!("Expected LatencySloExceeded, got {:?}", other),
    }
}
