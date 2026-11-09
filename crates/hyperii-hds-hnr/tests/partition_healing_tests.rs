#![forbid(unsafe_code)]
//! Integration tests for Stage 108: Planetary Transoceanic Partition-Healing & Topological Quorum Consensus

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::{
    PartitionHealingDescriptor, PartitionHealingEngine, PartitionHealingError,
    FLAG_HEALING_SETTLEMENT_LATCHED, FLAG_PARTITION_CUT_DETECTED, FLAG_QUORUM_COALESCED,
    FLAG_RECONNECTION_RECONCILED, MAX_HEALING_LATENCY_NS, PARTITION_HEALING_MAGIC,
    PARTITION_HEALING_WIRE_LEN,
};
use std::time::{Duration, Instant};

#[test]
fn integration_stage108_partition_healing_lifecycle() {
    let base_root = [0x11u8; 32];
    let mut engine = PartitionHealingEngine::new(base_root);
    assert_eq!(engine.current_epoch, 0);
    assert_eq!(engine.current_state_root, base_root);

    let coord_hgei = HgeiV3([0xAA; 32]);
    let partition_id = 42u32;
    let local_vclock = 100_001u64;

    // 3 severed transoceanic submarine cable edges (e.g. Atlantic AC-1, Pacific NCP, Indian SMW5)
    let severed_edges = [
        ([0x01; 32], [0x02; 32]),
        ([0x03; 32], [0x04; 32]),
        ([0x05; 32], [0x06; 32]),
    ];

    // Step 1: Detect partition cut
    let cut_root = engine
        .execute_step1_detect_partition_cut(coord_hgei, partition_id, &severed_edges, local_vclock)
        .expect("step 1 detect cut must succeed");
    assert_ne!(cut_root, [0u8; 32]);

    // Step 2: Reconcile partition delta
    let remote_state_root = [0x55u8; 32];
    let delta_keys = [
        "route:subsea:tokyo-pacific",
        "route:subsea:london-atlantic",
        "route:subsea:singapore-indianocean",
    ];
    let delta_values: [&[u8]; 3] = [b"pop-tyo-01", b"pop-lon-04", b"pop-sin-02"];

    let (divergent_digest, crdt_merkle_root, reconciled_count) = engine
        .execute_step2_reconcile_partition_delta(
            &cut_root,
            &remote_state_root,
            &delta_keys,
            &delta_values,
        )
        .expect("step 2 delta reconciliation must succeed");

    assert_eq!(reconciled_count, 3);
    assert_ne!(divergent_digest, [0u8; 32]);
    assert_ne!(crdt_merkle_root, [0u8; 32]);

    // Step 3: Coalesce mesh & latch epoch 1
    let start_time = Instant::now();
    let desc = engine
        .execute_step3_coalesce_mesh_and_latch(
            coord_hgei,
            partition_id,
            cut_root,
            divergent_digest,
            crdt_merkle_root,
            reconciled_count,
            1,
            local_vclock,
            start_time,
        )
        .expect("step 3 coalesce must succeed");

    assert_eq!(desc.magic, PARTITION_HEALING_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_PARTITION_CUT_DETECTED
            | FLAG_RECONNECTION_RECONCILED
            | FLAG_QUORUM_COALESCED
            | FLAG_HEALING_SETTLEMENT_LATCHED
    );
    assert_eq!(desc.reconciled_nodes_count, 3);
    assert_eq!(desc.healing_epoch, 1);
    assert_eq!(desc.partition_id, partition_id);
    assert_eq!(desc.vector_clock_tick, local_vclock);
    assert_eq!(desc.coordinator_hgei, coord_hgei);
    assert_eq!(desc.partition_cut_root, cut_root);
    assert_eq!(desc.divergent_state_digest, divergent_digest);
    assert_eq!(desc.crdt_delta_merkle_root, crdt_merkle_root);
    assert_ne!(desc.coalesced_mesh_state_root, [0u8; 32]);
    assert_eq!(engine.current_epoch, 1);
    assert_eq!(engine.current_state_root, desc.coalesced_mesh_state_root);

    // Continuous healing epoch 2
    let remote_state_root_2 = [0x66u8; 32];
    let delta_keys_2 = ["route:subsea:sydney-southerncross"];
    let delta_values_2: [&[u8]; 1] = [b"pop-syd-01"];
    let (div_2, crdt_2, count_2) = engine
        .execute_step2_reconcile_partition_delta(
            &cut_root,
            &remote_state_root_2,
            &delta_keys_2,
            &delta_values_2,
        )
        .expect("step 2 epoch 2 must succeed");

    let desc_2 = engine
        .execute_step3_coalesce_mesh_and_latch(
            coord_hgei,
            partition_id,
            cut_root,
            div_2,
            crdt_2,
            count_2,
            2,
            local_vclock + 1,
            Instant::now(),
        )
        .expect("step 3 epoch 2 must succeed");

    assert_eq!(desc_2.healing_epoch, 2);
    assert_eq!(engine.current_epoch, 2);
    assert_ne!(
        desc_2.coalesced_mesh_state_root,
        desc.coalesced_mesh_state_root
    );
}

#[test]
fn integration_stage108_partition_healing_16_point_tamper_matrix() {
    let mut engine = PartitionHealingEngine::new([0x33u8; 32]);
    let coord = HgeiV3([0x77u8; 32]);
    let cut = [0x44u8; 32];
    let div = [0x55u8; 32];
    let crdt = [0x66u8; 32];

    let desc = engine
        .execute_step3_coalesce_mesh_and_latch(
            coord,
            10,
            cut,
            div,
            crdt,
            5,
            1,
            200_000,
            Instant::now(),
        )
        .expect("baseline coalesce must succeed");

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), PARTITION_HEALING_WIRE_LEN);

    // Baseline validation must succeed
    assert!(PartitionHealingDescriptor::from_wire_bytes(&wire).is_ok());

    // 16-point single-bit flip tamper sweep across the 224-byte wire descriptor
    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        7,   // reconciled_nodes_count[1]
        11,  // healing_epoch[3]
        15,  // partition_id[3]
        23,  // vector_clock_tick[7]
        31,  // execution_latency_ns[7]
        45,  // coordinator_hgei[13]
        75,  // partition_cut_root[11]
        110, // divergent_state_digest[14]
        140, // crdt_delta_merkle_root[12]
        175, // coalesced_mesh_state_root[15]
        200, // mac[8]
        223, // mac[31]
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x01; // single-bit flip
        let res = PartitionHealingDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at wire offset {} MUST be cryptographically rejected",
            offset
        );
    }
}

#[test]
fn integration_stage108_partition_healing_latency_slo_and_regression_enforcement() {
    let mut engine = PartitionHealingEngine::new([0x22u8; 32]);
    let coord = HgeiV3([0x88u8; 32]);
    let cut = [0x11u8; 32];
    let div = [0x22u8; 32];
    let crdt = [0x33u8; 32];

    // Latch epoch 10
    let res = engine.execute_step3_coalesce_mesh_and_latch(
        coord,
        1,
        cut,
        div,
        crdt,
        2,
        10,
        500,
        Instant::now(),
    );
    assert!(res.is_ok());

    // Epoch regression rejection: epoch 10 attempted again
    let reg_res = engine.execute_step3_coalesce_mesh_and_latch(
        coord,
        1,
        cut,
        div,
        crdt,
        2,
        10,
        501,
        Instant::now(),
    );
    match reg_res {
        Err(PartitionHealingError::InvalidEpochProgression {
            previous,
            attempted,
        }) => {
            assert_eq!(previous, 10);
            assert_eq!(attempted, 10);
        }
        _ => panic!("Expected InvalidEpochProgression on epoch 10 -> 10"),
    }

    // Epoch regression rejection: epoch 5 attempted
    let reg_res_lower = engine.execute_step3_coalesce_mesh_and_latch(
        coord,
        1,
        cut,
        div,
        crdt,
        2,
        5,
        502,
        Instant::now(),
    );
    assert!(matches!(
        reg_res_lower,
        Err(PartitionHealingError::InvalidEpochProgression { .. })
    ));

    // Zero vector clock rejection
    let zero_vclock_res = engine.execute_step3_coalesce_mesh_and_latch(
        coord,
        1,
        cut,
        div,
        crdt,
        2,
        11,
        0,
        Instant::now(),
    );
    assert_eq!(zero_vclock_res, Err(PartitionHealingError::ZeroVectorClock));

    // Zero reconciled nodes count rejection
    let zero_nodes_res = engine.execute_step3_coalesce_mesh_and_latch(
        coord,
        1,
        cut,
        div,
        crdt,
        0,
        11,
        503,
        Instant::now(),
    );
    assert_eq!(
        zero_nodes_res,
        Err(PartitionHealingError::ZeroReconciledNodes)
    );

    // Latency SLO violation rejection (> 10.0 ms)
    let simulated_past_start = Instant::now()
        .checked_sub(Duration::from_millis(25))
        .expect("subtraction of 25ms should succeed");

    let slo_res = engine.execute_step3_coalesce_mesh_and_latch(
        coord,
        1,
        cut,
        div,
        crdt,
        2,
        11,
        504,
        simulated_past_start,
    );

    match slo_res {
        Err(PartitionHealingError::LatencySloExceeded { elapsed_ns, max_ns }) => {
            assert!(elapsed_ns >= 25_000_000);
            assert_eq!(max_ns, MAX_HEALING_LATENCY_NS);
        }
        _ => panic!("Expected LatencySloExceeded when simulated elapsed time is 25ms"),
    }
}
