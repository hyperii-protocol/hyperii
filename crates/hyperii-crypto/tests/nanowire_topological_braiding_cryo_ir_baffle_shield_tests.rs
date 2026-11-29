#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snir, make_test_snir_node, SnirDescriptor, SnirError,
    SnirIrBaffleNode, SnirIrBaffleShieldEngine, MAX_SNIR_LATENCY_NS,
    PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY, PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
    PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD, SNIR_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnirIrBaffleShieldEngine {
    SnirIrBaffleShieldEngine::new(
        blake3_hash(b"SNIR-INT-MAC-KEY-V1"),
        blake3_hash(b"SNIR-INT-TX-HGEI-V1"),
        blake3_hash(b"SNIR-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage341_snir_ir_baffle_shield_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnirIrBaffleNode> = (0..4).map(|i| make_test_snir_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE,
            1,
            &nodes_e1,
            230_000,
        )
        .expect("epoch 1 SNIR latch must succeed");
    assert_eq!(wire1.len(), SNIR_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnirDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<SnirIrBaffleNode> = (0..7).map(|i| make_test_snir_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_SILICON_CARBIDE_ABSORBER_SHROUD,
            2,
            &nodes_e2,
            370_000,
        )
        .expect("epoch 2 SNIR latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.baffle_merkle_root, derive_merkle_root_snir(&nodes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnirDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNIR-WRONG-MAC-KEY");
    assert_eq!(
        SnirDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(SnirError::InvalidMac)
    );
}

#[test]
fn integration_stage341_snir_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<SnirIrBaffleNode> = (0..3).map(|i| make_test_snir_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY,
            5,
            &nodes_e5,
            165_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY,
            5,
            &nodes_e5,
            165_000
        ),
        Err(SnirError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY,
            4,
            &nodes_e5,
            165_000
        ),
        Err(SnirError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_LIGHT_TIGHT_INDIUM_SEAL_CAVITY,
            6,
            &nodes_e5,
            MAX_SNIR_LATENCY_NS + 10,
        ),
        Err(SnirError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<SnirIrBaffleNode> = (0..3).map(|i| make_test_snir_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 185_000)
        .expect("step2 valid");
    forged_desc.mean_ir_photon_rejection_db_x100 ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage341_snir_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnirIrBaffleNode> = (0..6).map(|i| make_test_snir_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 1, &nodes, 340_000)
        .expect("clean latch must succeed");

    for offset in 0..SNIR_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnirDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering SNIR wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage341_snir_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnirIrBaffleNode> = (0..4).map(|i| make_test_snir_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 1, &nodes, 235_000)
        .expect("epoch 1 latch");

    assert_eq!(
        SnirDescriptor::verify_bytes(
            &[0u8; SNIR_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(SnirError::InvalidMagic([0u8; 4]))
    );
    assert_eq!(
        SnirDescriptor::verify_bytes(
            &[0xFFu8; SNIR_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(SnirError::InvalidMagic([0xFFu8; 4]))
    );
    assert_eq!(
        SnirDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SnirError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SnirDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SnirError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANS");
    assert_eq!(
        SnirDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SnirError::InvalidMagic(*b"HANS"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnirDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnirError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnirDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnirError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnirDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnirError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnirDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnirError::EmptyIrBaffleSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNIR_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnirDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnirError::LatencySloExceeded {
            latency_ns: MAX_SNIR_LATENCY_NS + 1,
            max_ns: MAX_SNIR_LATENCY_NS
        })
    );

    assert_eq!(
        SnirDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(SnirError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNIR-WRONG-PREV-ROOT");
    assert_eq!(
        SnirDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(SnirError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnirDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(SnirError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnirError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage341_snir_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnirIrBaffleNode> = (0..4).map(|i| make_test_snir_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_MULTI_TIER_BLACKBODY_IR_BAFFLE, 1, &nodes)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 175_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnirError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnirError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnirError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
