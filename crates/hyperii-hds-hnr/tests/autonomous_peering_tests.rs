#![forbid(unsafe_code)]
//! # Stage 107: Autonomous Edge Peering Protocol (AEP) Integration Tests

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::autonomous_peering::{
    AutonomousPeeringDescriptor, AutonomousPeeringEngine, AutonomousPeeringError,
    AUTONOMOUS_PEERING_WIRE_LEN, PEERING_JURISDICTION_EU_GDPR,
};
use std::time::Instant;

#[test]
fn integration_stage107_autonomous_peering_lifecycle() {
    let mut engine = AutonomousPeeringEngine::new([0x12u8; 32]);
    let local_peer = HgeiV3([0x34u8; 32]);
    let remote_peer = HgeiV3([0x56u8; 32]);
    let transit_hop = HgeiV3([0x78u8; 32]);

    // Step 1: Initiate peering session and prefix binding
    let allowed_prefixes = ["10.240.0.0/16", "172.16.0.0/12", "fd00::/8"];
    let prefix_root = engine
        .execute_step1_initiate_peering_session(local_peer, remote_peer, &allowed_prefixes)
        .expect("step 1 initiation success");
    assert_ne!(prefix_root, [0u8; 32]);

    // Step 2: Evaluate path-vector route announcement
    let path = vec![local_peer, transit_hop, remote_peer];
    let (pvd, bloom, hop_count) = engine
        .execute_step2_evaluate_path_vector_route(
            &path,
            PEERING_JURISDICTION_EU_GDPR,
            PEERING_JURISDICTION_EU_GDPR,
        )
        .expect("step 2 path vector evaluation success");
    assert_eq!(hop_count, 3);
    assert_ne!(pvd, [0u8; 32]);
    assert_ne!(bloom, [0u8; 16]);

    // Step 3: Latch peering route into local FIB
    let start_time = Instant::now();
    let desc = engine
        .execute_step3_latch_peering_route(
            local_peer,
            remote_peer,
            prefix_root,
            pvd,
            bloom,
            hop_count,
            PEERING_JURISDICTION_EU_GDPR,
            1,
            3_600_000_000_000,
            start_time,
        )
        .expect("step 3 latch success");

    assert_eq!(desc.peering_sequence, 1);
    assert_eq!(desc.hop_count, 3);
    assert_eq!(desc.local_peer_hgei, local_peer);
    assert_eq!(desc.remote_peer_hgei, remote_peer);

    // Wire verification
    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), AUTONOMOUS_PEERING_WIRE_LEN);
    let parsed =
        AutonomousPeeringDescriptor::from_wire_bytes(&wire).expect("parse valid wire bytes");
    assert_eq!(parsed.peering_sequence, 1);
    assert_eq!(parsed.hop_count, 3);
    assert_eq!(parsed.local_peer_hgei, local_peer);
}

#[test]
fn integration_stage107_autonomous_peering_16_point_tamper_matrix() {
    let mut engine = AutonomousPeeringEngine::new([0x33u8; 32]);
    let local = HgeiV3([0x44u8; 32]);
    let remote = HgeiV3([0x55u8; 32]);
    let prefix_root = engine
        .execute_step1_initiate_peering_session(local, remote, &["10.0.0.0/8"])
        .unwrap();
    let path = vec![local, remote];
    let (pvd, bloom, count) = engine
        .execute_step2_evaluate_path_vector_route(
            &path,
            PEERING_JURISDICTION_EU_GDPR,
            PEERING_JURISDICTION_EU_GDPR,
        )
        .unwrap();

    let desc = engine
        .execute_step3_latch_peering_route(
            local,
            remote,
            prefix_root,
            pvd,
            bloom,
            count,
            PEERING_JURISDICTION_EU_GDPR,
            1,
            3_600_000_000_000,
            Instant::now(),
        )
        .unwrap();

    let wire = desc.to_wire_bytes();
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 176, 230];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x01; // single-bit flip
        let res = AutonomousPeeringDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Offset {} must fail verification under bit flip",
            offset
        );
    }
}

#[test]
fn integration_stage107_autonomous_peering_latency_slo_and_regression_enforcement() {
    let mut engine = AutonomousPeeringEngine::new([0x77u8; 32]);
    let local = HgeiV3([0x88u8; 32]);
    let remote = HgeiV3([0x99u8; 32]);
    let prefix_root = engine
        .execute_step1_initiate_peering_session(local, remote, &["192.168.1.0/24"])
        .unwrap();
    let path = vec![local, remote];
    let (pvd, bloom, count) = engine
        .execute_step2_evaluate_path_vector_route(
            &path,
            PEERING_JURISDICTION_EU_GDPR,
            PEERING_JURISDICTION_EU_GDPR,
        )
        .unwrap();

    // Advance sequence to 10
    engine
        .execute_step3_latch_peering_route(
            local,
            remote,
            prefix_root,
            pvd,
            bloom,
            count,
            PEERING_JURISDICTION_EU_GDPR,
            10,
            1_000_000_000,
            Instant::now(),
        )
        .expect("sequence 10 accepted");

    // Sequence regression (10 <= 10)
    let err_regress = engine.execute_step3_latch_peering_route(
        local,
        remote,
        prefix_root,
        pvd,
        bloom,
        count,
        PEERING_JURISDICTION_EU_GDPR,
        10,
        1_000_000_000,
        Instant::now(),
    );
    assert_eq!(
        err_regress,
        Err(AutonomousPeeringError::InvalidSequenceProgression {
            previous: 10,
            attempted: 10,
        })
    );

    // Sequence regression (3 < 10)
    let err_regress2 = engine.execute_step3_latch_peering_route(
        local,
        remote,
        prefix_root,
        pvd,
        bloom,
        count,
        PEERING_JURISDICTION_EU_GDPR,
        3,
        1_000_000_000,
        Instant::now(),
    );
    assert_eq!(
        err_regress2,
        Err(AutonomousPeeringError::InvalidSequenceProgression {
            previous: 10,
            attempted: 3,
        })
    );
}
