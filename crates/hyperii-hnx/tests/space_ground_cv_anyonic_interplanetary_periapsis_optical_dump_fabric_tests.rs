#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanp, make_test_hanp_node, HanpDescriptor, HanpError,
    HanpPeriapsisDumpEngine, HanpPeriapsisDumpNode, HANP_DESCRIPTOR_BYTES, MAX_HANP_LATENCY_NS,
    PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK, PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
    PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
};

fn build_engine() -> HanpPeriapsisDumpEngine {
    HanpPeriapsisDumpEngine::new(
        blake3_hash(b"HANP-INT-MAC-KEY-V1"),
        blake3_hash(b"HANP-INT-TX-HGEI-V1"),
        blake3_hash(b"HANP-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage338_hanp_periapsis_optical_dump_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<HanpPeriapsisDumpNode> = (0..3).map(|i| make_test_hanp_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &nodes_e1, 265_000)
        .expect("epoch 1 HANP latch must succeed");
    assert_eq!(wire1.len(), HANP_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HanpDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<HanpPeriapsisDumpNode> = (0..6).map(|i| make_test_hanp_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK, 2, &nodes_e2, 425_000)
        .expect("epoch 2 HANP latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.dump_merkle_root, derive_merkle_root_hanp(&nodes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanpDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANP-WRONG-MAC-KEY");
    assert_eq!(
        HanpDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(HanpError::InvalidMac)
    );
}

#[test]
fn integration_stage338_hanp_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e4: Vec<HanpPeriapsisDumpNode> = (0..2).map(|i| make_test_hanp_node(i, 4)).collect();

    engine
        .execute_and_latch(
            PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
            4,
            &nodes_e4,
            195_000,
        )
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
            4,
            &nodes_e4,
            195_000,
        ),
        Err(HanpError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
            3,
            &nodes_e4,
            195_000,
        ),
        Err(HanpError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
            5,
            &nodes_e4,
            MAX_HANP_LATENCY_NS + 100,
        ),
        Err(HanpError::LatencySloExceeded { .. })
    ));

    let nodes_e5: Vec<HanpPeriapsisDumpNode> = (0..2).map(|i| make_test_hanp_node(i, 5)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 5, &nodes_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 205_000)
        .expect("step2 valid");
    forged_desc.mean_periapsis_dump_fidelity_ppm ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage338_hanp_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HanpPeriapsisDumpNode> = (0..5).map(|i| make_test_hanp_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &nodes, 365_000)
        .expect("clean latch must succeed");

    for offset in 0..HANP_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HanpDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering HANP wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage338_hanp_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HanpPeriapsisDumpNode> = (0..4).map(|i| make_test_hanp_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &nodes, 270_000)
        .expect("epoch 1 latch");

    assert_eq!(
        HanpDescriptor::verify_bytes(
            &[0u8; HANP_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(HanpError::InvalidMagic([0u8; 4]))
    );
    assert_eq!(
        HanpDescriptor::verify_bytes(
            &[0xFFu8; HANP_DESCRIPTOR_BYTES],
            &engine.mac_key(),
            &genesis,
            None
        ),
        Err(HanpError::InvalidMagic([0xFFu8; 4]))
    );
    assert_eq!(
        HanpDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HanpError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HanpDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HanpError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNSL");
    assert_eq!(
        HanpDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HanpError::InvalidMagic(*b"SNSL"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HanpDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HanpError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x02;
    assert_eq!(
        HanpDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HanpError::InvalidFlags(0x02))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HanpDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HanpError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HanpDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HanpError::EmptyPeriapsisDumpSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANP_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HanpDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HanpError::LatencySloExceeded {
            latency_ns: MAX_HANP_LATENCY_NS + 1,
            max_ns: MAX_HANP_LATENCY_NS
        })
    );

    assert_eq!(
        HanpDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(HanpError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANP-WRONG-PREV-ROOT");
    assert_eq!(
        HanpDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(HanpError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HanpDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(HanpError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanpError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_frames(), 1);
}

#[test]
fn integration_stage338_hanp_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HanpPeriapsisDumpNode> = (0..4).map(|i| make_test_hanp_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &nodes)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanpError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_frames(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanpError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HanpError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_frames(), 0);
}
