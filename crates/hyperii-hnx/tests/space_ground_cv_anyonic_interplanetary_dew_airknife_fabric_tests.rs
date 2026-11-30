#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_haot, make_test_haot_node, HaotDescriptor, HaotDewAirknifeEngine,
    HaotDewAirknifeNode, HaotError, HAOT_DESCRIPTOR_BYTES, MAX_HAOT_LATENCY_NS,
    PROFILE_CAPACITIVE_DEW_CELL_PREEMPT, PROFILE_CLOSED_LOOP_MIRROR_HEATER,
    PROFILE_DRY_N2_AIR_KNIFE_CURTAIN,
};

fn build_engine() -> HaotDewAirknifeEngine {
    HaotDewAirknifeEngine::new(
        blake3_hash(b"HAOT-INT-MAC-KEY-V1"),
        blake3_hash(b"HAOT-INT-TX-HGEI-V1"),
        blake3_hash(b"HAOT-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage396_haot_dew_airknife_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<HaotDewAirknifeNode> = (0..4).map(|i| make_test_haot_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &nodes_e1, 200_000)
        .expect("epoch 1 HAOT latch must succeed");
    assert_eq!(wire1.len(), HAOT_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        HaotDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<HaotDewAirknifeNode> = (0..7).map(|i| make_test_haot_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_CLOSED_LOOP_MIRROR_HEATER, 2, &nodes_e2, 340_000)
        .expect("epoch 2 HAOT latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.dew_merkle_root, derive_merkle_root_haot(&nodes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HaotDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HAOT-WRONG-MAC-KEY");
    assert_eq!(
        HaotDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(HaotError::InvalidMac)
    );
}

#[test]
fn integration_stage396_haot_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<HaotDewAirknifeNode> = (0..3).map(|i| make_test_haot_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_CAPACITIVE_DEW_CELL_PREEMPT, 5, &nodes_e5, 190_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_CAPACITIVE_DEW_CELL_PREEMPT, 5, &nodes_e5, 190_000),
        Err(HaotError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_CAPACITIVE_DEW_CELL_PREEMPT, 4, &nodes_e5, 190_000),
        Err(HaotError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_CAPACITIVE_DEW_CELL_PREEMPT,
            6,
            &nodes_e5,
            MAX_HAOT_LATENCY_NS + 10,
        ),
        Err(HaotError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<HaotDewAirknifeNode> = (0..3).map(|i| make_test_haot_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 210_000)
        .expect("step2 valid");
    forged_desc.mean_dew_suppression_fidelity_ppm ^= 0x04;
    assert_eq!(
        engine.step3_verify_and_latch(&forged_desc, &nodes_e6),
        Err(HaotError::InvalidTelemetryDigest)
    );

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage396_haot_single_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaotDewAirknifeNode> = (0..5).map(|i| make_test_haot_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(PROFILE_CLOSED_LOOP_MIRROR_HEATER, 1, &nodes, 250_000)
        .expect("initial latch must succeed");

    for byte_idx in 0..HAOT_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[byte_idx] ^= 0x01;
        let res =
            HaotDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "byte offset {byte_idx} tampering must fail verification"
        );
    }
}

#[test]
fn integration_stage396_haot_wire_frame_validation_errors() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaotDewAirknifeNode> = (0..4).map(|i| make_test_haot_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &nodes, 220_000)
        .expect("valid latch");

    assert!(matches!(
        HaotDescriptor::verify_bytes(&[0u8; 240], &engine.mac_key(), &genesis, Some(&nodes)),
        Err(HaotError::InvalidMagic([0, 0, 0, 0]))
    ));
    assert!(matches!(
        HaotDescriptor::verify_bytes(&[0xFFu8; 240], &engine.mac_key(), &genesis, Some(&nodes)),
        Err(HaotError::InvalidMagic([0xFF, 0xFF, 0xFF, 0xFF]))
    ));
    assert_eq!(
        HaotDescriptor::verify_bytes(&wire[..100], &engine.mac_key(), &genesis, None),
        Err(HaotError::InvalidLength {
            expected: HAOT_DESCRIPTOR_BYTES,
            actual: 100
        })
    );

    let mut long_wire = wire.to_vec();
    long_wire.push(0xAA);
    assert_eq!(
        HaotDescriptor::verify_bytes(&long_wire, &engine.mac_key(), &genesis, None),
        Err(HaotError::InvalidLength {
            expected: HAOT_DESCRIPTOR_BYTES,
            actual: 241
        })
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HaotDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HaotError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HaotDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HaotError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HaotDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HaotError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HaotDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HaotError::EmptyDewNodeSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HAOT_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HaotDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HaotError::LatencySloExceeded {
            latency_ns: MAX_HAOT_LATENCY_NS + 1,
            max_ns: MAX_HAOT_LATENCY_NS
        })
    );

    assert_eq!(
        HaotDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(HaotError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HAOT-WRONG-PREV-ROOT");
    assert_eq!(
        HaotDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(HaotError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HaotDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(HaotError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaotError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage396_haot_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaotDewAirknifeNode> = (0..4).map(|i| make_test_haot_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &nodes)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 190_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaotError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaotError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaotError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
