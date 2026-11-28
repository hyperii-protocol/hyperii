#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snci, make_test_snci_node, SnciCirculatorIsolatorNode,
    SnciCryoCirculatorIsolatorEngine, SnciDescriptor, SnciError, MAX_SNCI_LATENCY_NS,
    PROFILE_FLUX_BIASED_BACKACTION_GUARD, PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
    PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR, SNCI_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnciCryoCirculatorIsolatorEngine {
    SnciCryoCirculatorIsolatorEngine::new(
        blake3_hash(b"SNCI-INT-MAC-KEY-V1"),
        blake3_hash(b"SNCI-INT-TX-HGEI-V1"),
        blake3_hash(b"SNCI-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage325_snci_cryo_circulator_isolator_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnciCirculatorIsolatorNode> =
        (0..4).map(|i| make_test_snci_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
            1,
            &nodes_e1,
            260_000,
        )
        .expect("epoch 1 SNCI latch must succeed");
    assert_eq!(wire1.len(), SNCI_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnciDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<SnciCirculatorIsolatorNode> =
        (0..7).map(|i| make_test_snci_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR,
            2,
            &nodes_e2,
            395_000,
        )
        .expect("epoch 2 SNCI latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.circulator_merkle_root,
        derive_merkle_root_snci(&nodes_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnciDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNCI-WRONG-MAC-KEY");
    assert_eq!(
        SnciDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(SnciError::InvalidMac)
    );
}

#[test]
fn integration_stage325_snci_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<SnciCirculatorIsolatorNode> =
        (0..3).map(|i| make_test_snci_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_FLUX_BIASED_BACKACTION_GUARD, 5, &nodes_e5, 170_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_FLUX_BIASED_BACKACTION_GUARD, 5, &nodes_e5, 170_000),
        Err(SnciError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_FLUX_BIASED_BACKACTION_GUARD, 4, &nodes_e5, 170_000),
        Err(SnciError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_FLUX_BIASED_BACKACTION_GUARD,
            6,
            &nodes_e5,
            MAX_SNCI_LATENCY_NS + 10,
        ),
        Err(SnciError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<SnciCirculatorIsolatorNode> =
        (0..3).map(|i| make_test_snci_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 190_000)
        .expect("step2 valid");
    forged_desc.mean_reverse_isolation_db_x100 ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage325_snci_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnciCirculatorIsolatorNode> =
        (0..6).map(|i| make_test_snci_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(
            PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
            1,
            &nodes,
            370_000,
        )
        .expect("clean latch must succeed");

    for offset in 0..SNCI_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnciDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering SNCI wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage325_snci_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnciCirculatorIsolatorNode> =
        (0..4).map(|i| make_test_snci_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
            1,
            &nodes,
            265_000,
        )
        .expect("epoch 1 latch");

    assert_eq!(
        SnciDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SnciError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SnciDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SnciError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANJ");
    assert_eq!(
        SnciDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SnciError::InvalidMagic(*b"HANJ"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnciDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnciError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnciDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnciError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnciDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnciError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnciDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnciError::EmptyCirculatorNodeSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNCI_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnciDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnciError::LatencySloExceeded {
            latency_ns: MAX_SNCI_LATENCY_NS + 1,
            max_ns: MAX_SNCI_LATENCY_NS
        })
    );

    assert_eq!(
        SnciDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(SnciError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNCI-WRONG-PREV-ROOT");
    assert_eq!(
        SnciDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(SnciError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnciDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(SnciError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnciError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}
