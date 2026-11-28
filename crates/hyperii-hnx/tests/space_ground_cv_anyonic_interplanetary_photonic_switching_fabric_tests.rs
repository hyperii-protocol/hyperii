#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hani, make_test_hani_node, HaniDescriptor, HaniError,
    HaniPhotonicSwitchNode, HaniPhotonicSwitchingEngine, HANI_DESCRIPTOR_BYTES,
    MAX_HANI_LATENCY_NS, PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
    PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH, PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION,
};

fn build_engine() -> HaniPhotonicSwitchingEngine {
    HaniPhotonicSwitchingEngine::new(
        blake3_hash(b"HANI-INT-MAC-KEY-V1"),
        blake3_hash(b"HANI-INT-TX-HGEI-V1"),
        blake3_hash(b"HANI-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage324_hani_photonic_switching_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<HaniPhotonicSwitchNode> = (0..3).map(|i| make_test_hani_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
            1,
            &nodes_e1,
            320_000,
        )
        .expect("epoch 1 HANI latch must succeed");
    assert_eq!(wire1.len(), HANI_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HaniDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<HaniPhotonicSwitchNode> = (0..6).map(|i| make_test_hani_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_QUANTUM_MEMORY_BUFFER_ARBITRATION,
            2,
            &nodes_e2,
            505_000,
        )
        .expect("epoch 2 HANI latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(
        desc2.photonic_merkle_root,
        derive_merkle_root_hani(&nodes_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HaniDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANI-WRONG-MAC-KEY");
    assert_eq!(
        HaniDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(HaniError::InvalidMac)
    );
}

#[test]
fn integration_stage324_hani_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e4: Vec<HaniPhotonicSwitchNode> = (0..2).map(|i| make_test_hani_node(i, 4)).collect();

    engine
        .execute_and_latch(
            PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH,
            4,
            &nodes_e4,
            200_000,
        )
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH,
            4,
            &nodes_e4,
            200_000,
        ),
        Err(HaniError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH,
            3,
            &nodes_e4,
            200_000,
        ),
        Err(HaniError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_INTERPLANETARY_WAVELENGTH_BURST_MESH,
            5,
            &nodes_e4,
            MAX_HANI_LATENCY_NS + 100,
        ),
        Err(HaniError::LatencySloExceeded { .. })
    ));

    let nodes_e5: Vec<HaniPhotonicSwitchNode> = (0..2).map(|i| make_test_hani_node(i, 5)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT, 5, &nodes_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 210_000)
        .expect("step2 valid");
    forged_desc.mean_photonic_switch_fidelity_ppm ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage324_hani_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaniPhotonicSwitchNode> = (0..5).map(|i| make_test_hani_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(
            PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
            1,
            &nodes,
            405_000,
        )
        .expect("clean latch must succeed");

    for offset in 0..HANI_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HaniDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering HANI wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage324_hani_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<HaniPhotonicSwitchNode> = (0..4).map(|i| make_test_hani_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_ALL_OPTICAL_PHOTONIC_CROSSCONNECT,
            1,
            &nodes,
            325_000,
        )
        .expect("epoch 1 latch");

    assert_eq!(
        HaniDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HaniError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HaniDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HaniError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNSW");
    assert_eq!(
        HaniDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HaniError::InvalidMagic(*b"SNSW"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HaniDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HaniError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x02;
    assert_eq!(
        HaniDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HaniError::InvalidFlags(0x02))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HaniDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HaniError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HaniDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HaniError::EmptyPhotonicNodeSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANI_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HaniDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HaniError::LatencySloExceeded {
            latency_ns: MAX_HANI_LATENCY_NS + 1,
            max_ns: MAX_HANI_LATENCY_NS
        })
    );

    assert_eq!(
        HaniDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(HaniError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANI-WRONG-PREV-ROOT");
    assert_eq!(
        HaniDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(HaniError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HaniDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(HaniError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(HaniError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_frames(), 1);
}
