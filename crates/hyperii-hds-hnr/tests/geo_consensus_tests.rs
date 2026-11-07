#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hds-hnr` Stage 43 Multi-Region Anycast Edge Mesh Geo-Distributed Consensus (`ADR-329`)

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::geo_consensus::{
    GeoConsensusError, GeoConsensusMesh, RegionalBatchCheckpoint, RegionalSubSwarm,
};
use hyperii_hds_hnr::GeoCoordinate;

fn make_region(
    id: u32,
    name: &str,
    pop: [u8; 8],
    lat: f64,
    lon: f64,
    nodes: u32,
    weight: u32,
) -> (RegionalSubSwarm, [u8; 32]) {
    let coords = GeoCoordinate::new(lat, lon).expect("valid coordinates");
    let hgei = HgeiV3([id as u8; 32]);
    let swarm = RegionalSubSwarm::new(id, name, pop, hgei, coords, nodes, weight);
    let mut secret = [0u8; 32];
    secret[0..4].copy_from_slice(&id.to_be_bytes());
    secret[4..8].copy_from_slice(b"SECR");
    (swarm, secret)
}

#[test]
fn integration_stage43_regional_checkpoint_wire_codec_and_tamper_detection() {
    let secret = [0x5Au8; 32];
    let state_root = [0xAAu8; 32];
    let prev_id = [0xBBu8; 32];

    let cp = RegionalBatchCheckpoint::new(
        0x01,
        1001,
        500,
        state_root,
        prev_id,
        256,
        75,
        1700000005000,
        &secret,
    );

    // 1. Verify exact 164-byte wire layout
    let wire = cp.to_bytes();
    assert_eq!(wire.len(), 164);
    assert_eq!(wire.len(), RegionalBatchCheckpoint::WIRE_LEN);

    // 2. Decode and verify all fields match exactly
    let decoded = RegionalBatchCheckpoint::from_bytes(&wire).expect("decoding succeeded");
    assert_eq!(decoded.region_id, 0x01);
    assert_eq!(decoded.regional_epoch, 1001);
    assert_eq!(decoded.global_epoch_fence, 500);
    assert_eq!(decoded.state_root, state_root);
    assert_eq!(decoded.prev_checkpoint_id, prev_id);
    assert_eq!(decoded.tx_count, 256);
    assert_eq!(decoded.voting_weight, 75);
    assert_eq!(decoded.timestamp_ms, 1700000005000);
    assert!(decoded.verify_signature(&secret));

    // 3. Test tamper detection across state root
    let mut tampered_wire = wire;
    tampered_wire[20] ^= 0x01; // flip 1 bit in state root
    let tampered_cp =
        RegionalBatchCheckpoint::from_bytes(&tampered_wire).expect("deserialization parses bytes");
    assert!(
        !tampered_cp.verify_signature(&secret),
        "Tampered state root must fail signature check"
    );

    // 4. Test tamper detection across epoch fence
    let mut tampered_fence_wire = wire;
    tampered_fence_wire[12] ^= 0xFF; // flip bits in global_epoch_fence
    let tampered_fence_cp = RegionalBatchCheckpoint::from_bytes(&tampered_fence_wire).unwrap();
    assert!(
        !tampered_fence_cp.verify_signature(&secret),
        "Tampered fence must fail signature check"
    );

    // 5. Test truncated wire rejection
    let short_wire = &wire[0..163];
    match RegionalBatchCheckpoint::from_bytes(short_wire) {
        Err(GeoConsensusError::InvalidCheckpointLength { expected, actual }) => {
            assert_eq!(expected, 164);
            assert_eq!(actual, 163);
        }
        _ => panic!("Expected InvalidCheckpointLength error on truncated wire"),
    }
}

#[test]
fn integration_stage43_multi_region_weighted_quorum_and_global_settlement() {
    let mut mesh = GeoConsensusMesh::new(10);

    // Register 5 global regions spanning 5 continents
    let (r1, s1) = make_region(1, "us-east-1", *b"IAD-US01", 39.0438, -77.4874, 16, 100);
    let (r2, s2) = make_region(2, "us-west-1", *b"SFO-US01", 37.7749, -122.4194, 12, 80);
    let (r3, s3) = make_region(3, "eu-central-1", *b"FRA-DE01", 50.1109, 8.6821, 16, 90);
    let (r4, s4) = make_region(4, "ap-east-1", *b"HKG-HK01", 22.3193, 114.1694, 10, 70);
    let (r5, s5) = make_region(5, "sa-east-1", *b"GRU-BR01", -23.5505, -46.6333, 8, 60);

    mesh.register_sub_swarm(r1, s1).unwrap();
    mesh.register_sub_swarm(r2, s2).unwrap();
    mesh.register_sub_swarm(r3, s3).unwrap();
    mesh.register_sub_swarm(r4, s4).unwrap();
    mesh.register_sub_swarm(r5, s5).unwrap();

    // Verify theoretical Haversine and fiber delays from US-East
    let rtt_matrix = mesh
        .calculate_weighted_rtt_matrix(1)
        .expect("matrix calculated");
    assert_eq!(rtt_matrix.len(), 5);
    // US-East to EU-Central distance should be ~6300-6600 km, fiber delay ~63-66 ms
    let eu_dist = rtt_matrix.iter().find(|(id, _, _)| *id == 3).unwrap();
    assert!(
        eu_dist.2 > 6000.0 && eu_dist.2 < 7000.0,
        "Distance to Frankfurt expected ~6500 km, got {}",
        eu_dist.2
    );
    assert!(
        eu_dist.1 > 60_000,
        "Fiber RTT to Frankfurt should exceed 60ms, got {} us",
        eu_dist.1
    );

    let total_weight = mesh.total_mesh_weight();
    assert_eq!(total_weight, 100 + 80 + 90 + 70 + 60); // 400
    let required_quorum = mesh.required_quorum_weight();
    assert_eq!(required_quorum, (400 * 2 / 3) + 1); // 266 + 1 = 267

    // Generate valid 1-RTT checkpoints from R1 (100), R2 (80), R3 (90) => 270 weight >= 267
    let cp1 = RegionalBatchCheckpoint::new(1, 1, 10, [0x11; 32], [0x00; 32], 50, 100, 1000, &s1);
    let cp2 = RegionalBatchCheckpoint::new(2, 1, 10, [0x22; 32], [0x00; 32], 30, 80, 1000, &s2);
    let cp3 = RegionalBatchCheckpoint::new(3, 1, 10, [0x33; 32], [0x00; 32], 40, 90, 1000, &s3);

    let commit_receipt = mesh
        .evaluate_global_consensus(&[cp1.clone(), cp2.clone(), cp3.clone()])
        .expect("Quorum achieved");

    assert_eq!(commit_receipt.global_sequence, 1);
    assert_eq!(commit_receipt.aggregated_weight, 270);
    assert_eq!(commit_receipt.participating_regions, vec![1, 2, 3]);
    assert_ne!(commit_receipt.consolidated_state_root, [0u8; 32]);
    assert_ne!(commit_receipt.receipt_digest, [0u8; 32]);

    // Test rejection on insufficient quorum (only R1 and R2 => 180 weight < 267)
    let cp1_next =
        RegionalBatchCheckpoint::new(1, 2, 10, [0x12; 32], cp1.compute_id(), 20, 100, 2000, &s1);
    let cp2_next =
        RegionalBatchCheckpoint::new(2, 2, 10, [0x23; 32], cp2.compute_id(), 25, 80, 2000, &s2);

    match mesh.evaluate_global_consensus(&[cp1_next, cp2_next]) {
        Err(GeoConsensusError::InsufficientGlobalQuorum {
            weight_gathered,
            weight_required,
        }) => {
            assert_eq!(weight_gathered, 180);
            assert_eq!(weight_required, 267);
        }
        other => panic!("Expected InsufficientGlobalQuorum, got {:?}", other),
    }

    // Test duplicate regional vote rejection
    let cp1_dup =
        RegionalBatchCheckpoint::new(1, 3, 10, [0x13; 32], cp1.compute_id(), 10, 100, 3000, &s1);
    match mesh.evaluate_global_consensus(&[cp1_dup.clone(), cp1_dup]) {
        Err(GeoConsensusError::DuplicateRegionalVote(1)) => {}
        other => panic!("Expected DuplicateRegionalVote, got {:?}", other),
    }
}

#[test]
fn integration_stage43_transoceanic_partition_resilience_and_monotonic_healing() {
    let mut mesh = GeoConsensusMesh::new(100);

    let (r1, s1) = make_region(1, "us-east-1", *b"IAD-US01", 39.0438, -77.4874, 16, 120);
    let (r2, s2) = make_region(2, "us-west-1", *b"SFO-US01", 37.7749, -122.4194, 14, 100);
    let (r3, s3) = make_region(3, "eu-central-1", *b"FRA-DE01", 50.1109, 8.6821, 16, 110);
    let (r4, s4) = make_region(4, "ap-east-1", *b"HKG-HK01", 22.3193, 114.1694, 10, 70);

    mesh.register_sub_swarm(r1, s1).unwrap();
    mesh.register_sub_swarm(r2, s2).unwrap();
    mesh.register_sub_swarm(r3, s3).unwrap();
    mesh.register_sub_swarm(r4, s4).unwrap();

    let baseline_weight = mesh.total_mesh_weight(); // 120 + 100 + 110 + 70 = 400
    assert_eq!(baseline_weight, 400);

    // 1. Simulate transatlantic partition severing EU and AP
    let status = mesh.simulate_network_partition(&[3, 4]);
    assert_eq!(status.total_weight, 400);
    assert_eq!(status.reachable_weight, 220); // 120 + 100
    assert_eq!(status.severed_regions, vec![3, 4]);
    assert!(
        !status.has_global_quorum,
        "220 weight is below 268 required for global quorum"
    );

    // 2. In isolated partition, R1 and R2 can still verify local checkpoints
    let cp1_local =
        RegionalBatchCheckpoint::new(1, 1, 100, [0xA1; 32], [0x00; 32], 10, 120, 5000, &s1);
    assert!(mesh.verify_regional_checkpoint(&cp1_local).is_ok());

    // 3. Foreign partition (EU) progresses independently under its own local lease
    let foreign_cp3 =
        RegionalBatchCheckpoint::new(3, 1, 105, [0xE1; 32], [0x00; 32], 15, 110, 5100, &s3);
    let foreign_cp4 =
        RegionalBatchCheckpoint::new(4, 1, 105, [0xC1; 32], [0x00; 32], 20, 70, 5200, &s4);

    // 4. Partition heals: reconcile foreign checkpoints
    let incorporated = mesh
        .reconcile_partition_healing(&[foreign_cp3, foreign_cp4])
        .expect("Healing succeeds");
    assert_eq!(incorporated, 2);

    // 5. Global fence monotonically advanced to highest observed lease
    assert_eq!(mesh.current_global_fence, 105);

    // 6. Mesh weight fully restored
    assert_eq!(mesh.total_mesh_weight(), 400);
}
