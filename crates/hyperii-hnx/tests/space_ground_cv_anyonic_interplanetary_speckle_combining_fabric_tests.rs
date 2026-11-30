#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_haog, make_test_haog_node, HaogDescriptor, HaogError,
    HaogSpeckleCombiningEngine, HaogSpeckleCombiningNode, HAOG_DESCRIPTOR_BYTES,
    MAX_HAOG_LATENCY_NS, PROFILE_DIVERSITY_LUCKY_IMAGING_SUM, PROFILE_HEX_MULTI_APERTURE_PISTON,
    PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT,
};

fn build_engine() -> HaogSpeckleCombiningEngine {
    HaogSpeckleCombiningEngine::new(
        blake3_hash(b"HAOG-INT-MAC-KEY-V1"),
        blake3_hash(b"HAOG-INT-TX-HGEI-V1"),
        blake3_hash(b"HAOG-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage370_haog_speckle_combining_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<HaogSpeckleCombiningNode> =
        (0..4).map(|i| make_test_haog_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT,
            1,
            &nodes_e1,
            215_000,
        )
        .expect("epoch 1 HAOG latch must succeed");
    assert_eq!(wire1.len(), HAOG_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        HaogDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<HaogSpeckleCombiningNode> =
        (0..7).map(|i| make_test_haog_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_HEX_MULTI_APERTURE_PISTON, 2, &nodes_e2, 345_000)
        .expect("epoch 2 HAOG latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.speckle_merkle_root,
        derive_merkle_root_haog(&nodes_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HaogDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HAOG-WRONG-MAC-KEY");
    assert_eq!(
        HaogDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(HaogError::InvalidMac)
    );
}

#[test]
fn integration_stage370_haog_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<HaogSpeckleCombiningNode> =
        (0..3).map(|i| make_test_haog_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_DIVERSITY_LUCKY_IMAGING_SUM, 5, &nodes_e5, 175_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_DIVERSITY_LUCKY_IMAGING_SUM, 5, &nodes_e5, 175_000),
        Err(HaogError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_DIVERSITY_LUCKY_IMAGING_SUM, 4, &nodes_e5, 175_000),
        Err(HaogError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_DIVERSITY_LUCKY_IMAGING_SUM,
            6,
            &nodes_e5,
            MAX_HAOG_LATENCY_NS + 10,
        ),
        Err(HaogError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<HaogSpeckleCombiningNode> =
        (0..3).map(|i| make_test_haog_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 190_000)
        .expect("step2 valid");
    forged_desc.mean_aperture_combining_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage370_haog_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaogSpeckleCombiningNode> = (0..6).map(|i| make_test_haog_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &nodes, 320_000)
        .expect("clean latch must succeed");

    for offset in 0..HAOG_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HaogDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering HAOG wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage370_haog_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaogSpeckleCombiningNode> = (0..4).map(|i| make_test_haog_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &nodes, 230_000)
        .expect("epoch 1 latch");

    assert_eq!(
        HaogDescriptor::verify_bytes(
            &[0u8; HAOG_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(HaogError::InvalidMagic([0u8; 4]))
    );
    assert_eq!(
        HaogDescriptor::verify_bytes(
            &[0xFFu8; HAOG_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(HaogError::InvalidMagic([0xFFu8; 4]))
    );
    assert_eq!(
        HaogDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HaogError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HaogDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HaogError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNTL");
    assert_eq!(
        HaogDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HaogError::InvalidMagic(*b"SNTL"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HaogDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HaogError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HaogDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HaogError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HaogDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HaogError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HaogDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HaogError::EmptySpeckleNodeSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HAOG_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HaogDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HaogError::LatencySloExceeded {
            latency_ns: MAX_HAOG_LATENCY_NS + 1,
            max_ns: MAX_HAOG_LATENCY_NS
        })
    );

    assert_eq!(
        HaogDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(HaogError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HAOG-WRONG-PREV-ROOT");
    assert_eq!(
        HaogDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(HaogError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HaogDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(HaogError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaogError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage370_haog_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaogSpeckleCombiningNode> = (0..4).map(|i| make_test_haog_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &nodes)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 180_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaogError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaogError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaogError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
