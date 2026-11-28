#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snmv, make_test_snmv_node, SnmvCalibrationNode, SnmvDescriptor,
    SnmvError, SnmvPauliCalibrationEngine, MAX_SNMV_LATENCY_NS,
    PROFILE_CHERN_NONABELIAN_ERROR_MITIGATION, PROFILE_MAJORANA_PAULI_FRAME_TRACKER,
    PROFILE_ZNE_DYNAMIC_DECOUPLING, SNMV_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnmvPauliCalibrationEngine {
    SnmvPauliCalibrationEngine::new(
        blake3_hash(b"SNMV-INT-MAC-KEY-V1"),
        blake3_hash(b"SNMV-INT-TX-HGEI-V1"),
        blake3_hash(b"SNMV-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage301_snmv_pauli_calibration_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnmvCalibrationNode> = (0..4).map(|i| make_test_snmv_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_MAJORANA_PAULI_FRAME_TRACKER, 1, &nodes_e1, 320_000)
        .expect("epoch 1 calibration must latch");
    assert_eq!(wire1.len(), SNMV_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);

    let verified1 =
        SnmvDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire frame must verify");
    assert_eq!(verified1, desc1);

    let prev_root = engine.last_state_root();
    let nodes_e2: Vec<SnmvCalibrationNode> = (0..7).map(|i| make_test_snmv_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_CHERN_NONABELIAN_ERROR_MITIGATION,
            2,
            &nodes_e2,
            640_000,
        )
        .expect("epoch 2 calibration must latch");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.calibration_merkle_root,
        derive_merkle_root_snmv(&nodes_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);

    let verified2 =
        SnmvDescriptor::verify_bytes(&wire2, &engine.mac_key(), &prev_root, Some(&nodes_e2))
            .expect("epoch 2 wire frame must verify against chained root");
    assert_eq!(verified2, desc2);
}

#[test]
fn integration_stage301_snmv_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e1: Vec<SnmvCalibrationNode> = (0..3).map(|i| make_test_snmv_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_ZNE_DYNAMIC_DECOUPLING, 5, &nodes_e1, 150_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    let replay_err = engine
        .execute_and_latch(PROFILE_ZNE_DYNAMIC_DECOUPLING, 5, &nodes_e1, 150_000)
        .expect_err("replaying epoch 5 must be rejected");
    assert_eq!(
        replay_err,
        SnmvError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        }
    );

    let rollback_err = engine
        .execute_and_latch(PROFILE_ZNE_DYNAMIC_DECOUPLING, 4, &nodes_e1, 150_000)
        .expect_err("rolling back to epoch 4 must be rejected");
    assert_eq!(
        rollback_err,
        SnmvError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        }
    );

    let slo_err = engine
        .execute_and_latch(
            PROFILE_ZNE_DYNAMIC_DECOUPLING,
            6,
            &nodes_e1,
            MAX_SNMV_LATENCY_NS + 50,
        )
        .expect_err("SLO excess must be rejected");
    assert!(matches!(slo_err, SnmvError::LatencySloExceeded { .. }));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage301_snmv_adversarial_16_point_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnmvCalibrationNode> = (0..6).map(|i| make_test_snmv_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_MAJORANA_PAULI_FRAME_TRACKER, 1, &nodes, 500_000)
        .expect("clean latch must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // evaluated_nodes_count
        16,  // mean_pauli_x_correction_ppm
        24,  // mean_chern_parity_fidelity_ppm
        40,  // execution_latency_ns
        48,  // tx_master_hgei
        80,  // rx_target_hgei
        112, // calibration_merkle_root
        144, // telemetry_digest
        176, // latched_post_state_root
        208, // keyed_blake3_mac[0]
        239, // keyed_blake3_mac[31]
    ];

    for offset in tamper_offsets {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnmvDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering SNMV wire byte offset {offset} must fail verification"
        );
    }
}
