#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snjb, make_test_snjb_node, SnjbBiasFilterNode, SnjbDescriptor,
    SnjbError, SnjbJosephsonBiasFilterEngine, MAX_SNJB_LATENCY_NS,
    PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS, PROFILE_JOSEPHSON_FLUX_BIAS_ECCOSORB_FILTER,
    PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, SNJB_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnjbJosephsonBiasFilterEngine {
    SnjbJosephsonBiasFilterEngine::new(
        blake3_hash(b"SNJB-INT-MAC-KEY-V1"),
        blake3_hash(b"SNJB-INT-TX-HGEI-V1"),
        blake3_hash(b"SNJB-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage327_snjb_josephson_bias_filter_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnjbBiasFilterNode> = (0..4).map(|i| make_test_snjb_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
            1,
            &nodes_e1,
            235_000,
        )
        .expect("epoch 1 SNJB latch must succeed");
    assert_eq!(wire1.len(), SNJB_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnjbDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<SnjbBiasFilterNode> = (0..7).map(|i| make_test_snjb_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_JOSEPHSON_FLUX_BIAS_ECCOSORB_FILTER,
            2,
            &nodes_e2,
            355_000,
        )
        .expect("epoch 2 SNJB latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.filter_merkle_root, derive_merkle_root_snjb(&nodes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnjbDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNJB-WRONG-MAC-KEY");
    assert_eq!(
        SnjbDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(SnjbError::InvalidMac)
    );
}

#[test]
fn integration_stage327_snjb_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<SnjbBiasFilterNode> = (0..3).map(|i| make_test_snjb_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS,
            5,
            &nodes_e5,
            165_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS,
            5,
            &nodes_e5,
            165_000,
        ),
        Err(SnjbError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS,
            4,
            &nodes_e5,
            165_000,
        ),
        Err(SnjbError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS,
            6,
            &nodes_e5,
            MAX_SNJB_LATENCY_NS + 1,
        ),
        Err(SnjbError::LatencySloExceeded { .. })
    ));

    let mut bad_nodes = nodes_e5.clone();
    bad_nodes[2].johnson_noise_suppression_ppm = 990_000;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS,
            7,
            &bad_nodes,
            165_000,
        ),
        Err(SnjbError::ThresholdBelowMinimum {
            index: 2,
            field: "johnson_noise_suppression_ppm",
            ..
        })
    ));

    let mut hot_nodes = nodes_e5;
    hot_nodes[0].thermalized_stage_temp_mk = 150;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS,
            8,
            &hot_nodes,
            165_000,
        ),
        Err(SnjbError::NodeOutOfBounds {
            index: 0,
            field: "thermalized_stage_temp_mk",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage327_snjb_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnjbBiasFilterNode> = (0..5).map(|i| make_test_snjb_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &nodes, 245_000)
        .expect("baseline epoch 1 SNJB latch");

    for offset in 0..SNJB_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            SnjbDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&nodes))
                .is_err(),
            "byte flip at offset {offset} must fail SNJB descriptor verification"
        );
    }
}

#[test]
fn integration_stage327_snjb_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnjbBiasFilterNode> = (0..4).map(|i| make_test_snjb_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &nodes, 220_000)
        .expect("baseline latch");

    assert_eq!(
        SnjbDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SnjbError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SnjbDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SnjbError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANK");
    assert_eq!(
        SnjbDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SnjbError::InvalidMagic(*b"HANK"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnjbDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnjbError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnjbDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnjbError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnjbDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnjbError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnjbDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnjbError::EmptyBiasFilterNodeSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNJB_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnjbDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnjbError::LatencySloExceeded {
            latency_ns: MAX_SNJB_LATENCY_NS + 1,
            max_ns: MAX_SNJB_LATENCY_NS
        })
    );

    assert_eq!(
        SnjbDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(SnjbError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNJB-WRONG-PREV-ROOT");
    assert_eq!(
        SnjbDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(SnjbError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnjbDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(SnjbError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnjbError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage327_snjb_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnjbBiasFilterNode> = (0..4).map(|i| make_test_snjb_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &nodes)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 175_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnjbError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnjbError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
