#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanu, make_test_hanu_node, HanuDescriptor, HanuError,
    HanuVleoCrosslinkEngine, HanuVleoCrosslinkNode, HANU_DESCRIPTOR_BYTES, MAX_HANU_LATENCY_NS,
    PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER, PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
    PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
};

fn build_engine() -> HanuVleoCrosslinkEngine {
    HanuVleoCrosslinkEngine::new(
        blake3_hash(b"HANU-INT-MAC-KEY-V1"),
        blake3_hash(b"HANU-INT-TX-HGEI-V1"),
        blake3_hash(b"HANU-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage346_hanu_vleo_thermosphere_crosslink_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<HanuVleoCrosslinkNode> = (0..4).map(|i| make_test_hanu_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK,
            1,
            &nodes_e1,
            240_000,
        )
        .expect("epoch 1 HANU latch must succeed");
    assert_eq!(wire1.len(), HANU_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HanuDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<HanuVleoCrosslinkNode> = (0..7).map(|i| make_test_hanu_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_ATOMIC_OXYGEN_OPTICS_HANDOVER, 2, &nodes_e2, 390_000)
        .expect("epoch 2 HANU latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.vleo_merkle_root, derive_merkle_root_hanu(&nodes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanuDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANU-WRONG-MAC-KEY");
    assert_eq!(
        HanuDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(HanuError::InvalidMac)
    );
}

#[test]
fn integration_stage346_hanu_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<HanuVleoCrosslinkNode> = (0..3).map(|i| make_test_hanu_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
            5,
            &nodes_e5,
            175_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
            5,
            &nodes_e5,
            175_000
        ),
        Err(HanuError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
            4,
            &nodes_e5,
            175_000
        ),
        Err(HanuError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_THERMOSPHERIC_GRAVITY_WAVE_TRACK,
            6,
            &nodes_e5,
            MAX_HANU_LATENCY_NS + 10,
        ),
        Err(HanuError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<HanuVleoCrosslinkNode> = (0..3).map(|i| make_test_hanu_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 valid");
    forged_desc.mean_thermosphere_crosslink_fidelity_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage346_hanu_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HanuVleoCrosslinkNode> = (0..6).map(|i| make_test_hanu_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 1, &nodes, 350_000)
        .expect("clean latch must succeed");

    for offset in 0..HANU_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HanuDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering HANU wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage346_hanu_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HanuVleoCrosslinkNode> = (0..4).map(|i| make_test_hanu_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 1, &nodes, 250_000)
        .expect("epoch 1 latch");

    assert_eq!(
        HanuDescriptor::verify_bytes(
            &[0u8; HANU_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(HanuError::InvalidMagic([0u8; 4]))
    );
    assert_eq!(
        HanuDescriptor::verify_bytes(
            &[0xFFu8; HANU_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(HanuError::InvalidMagic([0xFFu8; 4]))
    );
    assert_eq!(
        HanuDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HanuError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HanuDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HanuError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNBT");
    assert_eq!(
        HanuDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HanuError::InvalidMagic(*b"SNBT"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HanuDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HanuError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HanuDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HanuError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HanuDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HanuError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HanuDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HanuError::EmptyVleoNodeSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANU_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HanuDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HanuError::LatencySloExceeded {
            latency_ns: MAX_HANU_LATENCY_NS + 1,
            max_ns: MAX_HANU_LATENCY_NS
        })
    );

    assert_eq!(
        HanuDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(HanuError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANU-WRONG-PREV-ROOT");
    assert_eq!(
        HanuDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(HanuError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HanuDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(HanuError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanuError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_frames(), 1);
}

#[test]
fn integration_stage346_hanu_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HanuVleoCrosslinkNode> = (0..4).map(|i| make_test_hanu_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_VLEO_DRAG_COMPENSATED_CROSSLINK, 1, &nodes)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 185_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanuError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_frames(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanuError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanuError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_frames(), 0);
}
