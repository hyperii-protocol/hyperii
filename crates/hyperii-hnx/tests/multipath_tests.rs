#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hnx` Stage 55 Multipath Transport & Seamless Mobility Migration Engine (`ADR-341`)

use hyperii_hnx::multipath::{
    InterfaceType, MigrationReason, MultipathError, MultipathMigrationDescriptor, MultipathSession,
    PathChallengeToken, PathResponseToken, PathStatus, SchedulerPolicy, MULTIPATH_MAGIC,
};

#[test]
fn integration_stage55_multipath_4way_path_validation_and_standby_promotion() {
    let session_secret = [0x42u8; 32];
    let initial_cid = [0xAAu8; 16];
    let mut session = MultipathSession::new(
        [0x01; 32],
        1,
        InterfaceType::Ethernet,
        5_000, // 5ms
        1_000_000,
        initial_cid,
        session_secret,
    );

    // 1. Add 3 additional candidate network interfaces
    session
        .add_path(2, InterfaceType::WiFi, 25_000, 300_000)
        .expect("add wifi succeeds");
    session
        .add_path(3, InterfaceType::Cellular5G, 35_000, 150_000)
        .expect("add cellular succeeds");
    session
        .add_path(4, InterfaceType::Satellite, 550_000, 25_000)
        .expect("add satellite succeeds");

    // Initially all 3 new paths are Probing
    assert_eq!(session.paths.get(&2).unwrap().status, PathStatus::Probing);
    assert_eq!(session.paths.get(&3).unwrap().status, PathStatus::Probing);
    assert_eq!(session.paths.get(&4).unwrap().status, PathStatus::Probing);

    // 2. Issue 4-way challenge tokens
    let c2 = session.create_path_challenge(2, 1000, [0x02; 8]).unwrap();
    let c3 = session.create_path_challenge(3, 1000, [0x03; 8]).unwrap();
    let c4 = session.create_path_challenge(4, 1000, [0x04; 8]).unwrap();

    // 3. Remote peer generates authenticated responses
    let r2 = session.handle_path_challenge(&c2, 1025).unwrap();
    let r3 = session.handle_path_challenge(&c3, 1035).unwrap();
    let r4 = session.handle_path_challenge(&c4, 1550).unwrap();

    // Verify token wire codecs
    assert_eq!(c2.to_bytes().len(), PathChallengeToken::WIRE_LEN);
    assert_eq!(r2.to_bytes().len(), PathResponseToken::WIRE_LEN);

    // 4. Validate responses and verify promotion to Standby
    session.validate_path_response(&r2, 1025, 100_000).unwrap();
    session.validate_path_response(&r3, 1035, 100_000).unwrap();
    session
        .validate_path_response(&r4, 1550, 1_000_000)
        .unwrap();

    assert_eq!(session.paths.get(&2).unwrap().status, PathStatus::Standby);
    assert_eq!(session.paths.get(&3).unwrap().status, PathStatus::Standby);
    assert_eq!(session.paths.get(&4).unwrap().status, PathStatus::Standby);

    // 5. Expired token rejection
    let c_late = session.create_path_challenge(2, 2000, [0x99; 8]).unwrap();
    let r_late = session.handle_path_challenge(&c_late, 2010).unwrap();
    // Simulate current time = 2000 + 500_000 with max drift = 50_000
    let err = session.validate_path_response(&r_late, 2000 + 500_000, 50_000);
    assert!(matches!(err, Err(MultipathError::PathChallengeFailed(_))));
}

#[test]
fn integration_stage55_multipath_scheduler_policies_under_path_dynamics() {
    let session_secret = [0x55u8; 32];
    let initial_cid = [0xB1; 16];
    let mut session = MultipathSession::new(
        [0x02; 32],
        1,
        InterfaceType::Ethernet,
        10, // 10 us (Fast local Ethernet)
        1_000_000,
        initial_cid,
        session_secret,
    );

    session
        .add_path(2, InterfaceType::WiFi, 40_000, 200_000)
        .unwrap();
    let c2 = session.create_path_challenge(2, 500, [0x11; 8]).unwrap();
    let r2 = session.handle_path_challenge(&c2, 540).unwrap();
    session.validate_path_response(&r2, 540, 100_000).unwrap();

    session
        .add_path(3, InterfaceType::Cellular5G, 20_000, 400_000)
        .unwrap();
    let c3 = session.create_path_challenge(3, 500, [0x12; 8]).unwrap();
    let r3 = session.handle_path_challenge(&c3, 520).unwrap();
    session.validate_path_response(&r3, 520, 100_000).unwrap();

    // Activate paths 2 and 3
    session.paths.get_mut(&2).unwrap().status = PathStatus::Active;
    session.paths.get_mut(&3).unwrap().status = PathStatus::Active;

    // 1. MinRtt: Ethernet is 10ms, 5G is 20ms, Wi-Fi is 40ms -> Selects Ethernet (path 1)
    let p_min1 = session
        .select_paths_for_policy(SchedulerPolicy::MinRtt)
        .unwrap();
    assert_eq!(p_min1, vec![1]);

    // Degrade Ethernet to 100ms
    session.paths.get_mut(&1).unwrap().smoothed_rtt_us = 100_000;
    // MinRtt must now switch to 5G (path 3, 20ms)
    let p_min2 = session
        .select_paths_for_policy(SchedulerPolicy::MinRtt)
        .unwrap();
    assert_eq!(p_min2, vec![3]);

    // 2. RedundantFastest: Duplicates payload to all 3 active paths
    let test_payload = b"CRITICAL_SWARM_SAFETY_DIRECTIVE";
    let frames = session
        .schedule_frames(test_payload, SchedulerPolicy::RedundantFastest)
        .unwrap();
    assert_eq!(frames.len(), 3);
    for (pid, f_payload) in &frames {
        assert_eq!(f_payload, test_payload);
        assert!([1, 2, 3].contains(pid));
    }

    // 3. BandwidthAggregation: Round-robin scheduling across active paths
    let f1 = session
        .schedule_frames(b"CHUNK_1", SchedulerPolicy::BandwidthAggregation)
        .unwrap();
    let f2 = session
        .schedule_frames(b"CHUNK_2", SchedulerPolicy::BandwidthAggregation)
        .unwrap();
    let f3 = session
        .schedule_frames(b"CHUNK_3", SchedulerPolicy::BandwidthAggregation)
        .unwrap();
    assert_eq!(f1.len(), 1);
    assert_eq!(f2.len(), 1);
    assert_eq!(f3.len(), 1);
    // All 3 scheduled on distinct paths
    let scheduled_paths = [f1[0].0, f2[0].0, f3[0].0];
    assert!(scheduled_paths.contains(&1));
    assert!(scheduled_paths.contains(&2));
    assert!(scheduled_paths.contains(&3));
}

#[test]
fn integration_stage55_make_before_break_migration_and_192b_wire_codec() {
    let session_secret = [0x99u8; 32];
    let old_cid = [0x55u8; 16];
    let mut session = MultipathSession::new(
        [0x03; 32],
        1,
        InterfaceType::WiFi,
        35_000,
        100_000,
        old_cid,
        session_secret,
    );

    // Setup 5G Cellular path as candidate for handover
    session
        .add_path(2, InterfaceType::Cellular5G, 15_000, 500_000)
        .unwrap();
    let challenge = session.create_path_challenge(2, 1000, [0x77; 8]).unwrap();
    let response = session.handle_path_challenge(&challenge, 1015).unwrap();
    session
        .validate_path_response(&response, 1015, 50_000)
        .unwrap();

    // Execute Make-Before-Break Migration
    let descriptor = session
        .execute_migration(2, MigrationReason::LowerLatencyAvailable, 2000, &challenge)
        .expect("migration succeeds");

    // Invariant 1: Seamless handover semantics
    assert_eq!(descriptor.old_path_id, 1);
    assert_eq!(descriptor.new_path_id, 2);
    assert_eq!(descriptor.new_interface_type, InterfaceType::Cellular5G);
    assert_eq!(descriptor.old_connection_id, old_cid);
    assert_ne!(descriptor.new_rotated_connection_id, old_cid);
    assert_eq!(session.active_path_id, 2);
    // Old path is preserved in Standby (not dropped)
    assert_eq!(session.paths.get(&1).unwrap().status, PathStatus::Standby);
    assert_eq!(session.paths.get(&2).unwrap().status, PathStatus::Active);

    // Invariant 2: 192-byte wire descriptor layout
    let wire = descriptor.to_wire_bytes();
    assert_eq!(wire.len(), MultipathMigrationDescriptor::WIRE_LEN);
    assert_eq!(wire.len(), 192);
    assert_eq!(&wire[0..4], &MULTIPATH_MAGIC);

    // Invariant 3: Decode & MAC verification
    let decoded = MultipathMigrationDescriptor::from_wire_bytes(&wire).unwrap();
    assert_eq!(decoded.session_id, descriptor.session_id);
    assert_eq!(decoded.migration_hlc, 2000);
    assert_eq!(decoded.path_epoch, 1);
    assert!(decoded.verify_mac(&session_secret));

    // Invariant 4: Bit-flip tampering rejection
    let mut tampered_cid = wire;
    tampered_cid[80] ^= 0x01; // Tamper new CID byte
    let dec_tampered = MultipathMigrationDescriptor::from_wire_bytes(&tampered_cid).unwrap();
    assert!(!dec_tampered.verify_mac(&session_secret));

    let mut tampered_reason = wire;
    tampered_reason[45] ^= 0x01; // Change 0x02 to 0x03
    let dec_tampered_reason =
        MultipathMigrationDescriptor::from_wire_bytes(&tampered_reason).unwrap();
    assert!(!dec_tampered_reason.verify_mac(&session_secret));

    // Short wire rejection
    assert_eq!(
        MultipathMigrationDescriptor::from_wire_bytes(&wire[0..180]),
        Err(MultipathError::InvalidWireLength {
            expected: 192,
            received: 180,
        })
    );
}
