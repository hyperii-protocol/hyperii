#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snsw, make_test_snsw_node, SnswCryoSwitchMatrixEngine,
    SnswDescriptor, SnswError, SnswSwitchMatrixNode, MAX_SNSW_LATENCY_NS,
    PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
    PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC, SNSW_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnswCryoSwitchMatrixEngine {
    SnswCryoSwitchMatrixEngine::new(
        blake3_hash(b"SNSW-INT-MAC-KEY-V1"),
        blake3_hash(b"SNSW-INT-TX-HGEI-V1"),
        blake3_hash(b"SNSW-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage323_snsw_cryo_switch_matrix_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let ports_e1: Vec<SnswSwitchMatrixNode> = (0..4).map(|i| make_test_snsw_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 1, &ports_e1, 265_000)
        .expect("epoch 1 SNSW latch must succeed");
    assert_eq!(wire1.len(), SNSW_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnswDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&ports_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let ports_e2: Vec<SnswSwitchMatrixNode> = (0..7).map(|i| make_test_snsw_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_SUPERCONDUCTING_ROUTER_MUX_FABRIC,
            2,
            &ports_e2,
            405_000,
        )
        .expect("epoch 2 SNSW latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.crossbar_merkle_root,
        derive_merkle_root_snsw(&ports_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnswDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&ports_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNSW-WRONG-MAC-KEY");
    assert_eq!(
        SnswDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&ports_e2)),
        Err(SnswError::InvalidMac)
    );
}

#[test]
fn integration_stage323_snsw_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let ports_e5: Vec<SnswSwitchMatrixNode> = (0..3).map(|i| make_test_snsw_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
            5,
            &ports_e5,
            175_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
            5,
            &ports_e5,
            175_000,
        ),
        Err(SnswError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
            4,
            &ports_e5,
            175_000,
        ),
        Err(SnswError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_LOW_DISSIPATION_CRYO_CMOS_ARBITER,
            6,
            &ports_e5,
            MAX_SNSW_LATENCY_NS + 10,
        ),
        Err(SnswError::LatencySloExceeded { .. })
    ));

    let ports_e6: Vec<SnswSwitchMatrixNode> = (0..3).map(|i| make_test_snsw_node(i, 6)).collect();
    let batch = engine
        .step1_validate_ports(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 6, &ports_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 valid");
    forged_desc.mean_crossbar_path_fidelity_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &ports_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage323_snsw_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let ports: Vec<SnswSwitchMatrixNode> = (0..6).map(|i| make_test_snsw_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 1, &ports, 375_000)
        .expect("clean latch must succeed");

    for offset in 0..SNSW_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnswDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&ports));
        assert!(
            res.is_err(),
            "tampering SNSW wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage323_snsw_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let ports: Vec<SnswSwitchMatrixNode> = (0..4).map(|i| make_test_snsw_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_CRYO_CROSSBAR_LINE_SWITCHING, 1, &ports, 270_000)
        .expect("epoch 1 latch");

    assert_eq!(
        SnswDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SnswError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SnswDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SnswError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANI");
    assert_eq!(
        SnswDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SnswError::InvalidMagic(*b"HANI"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnswDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnswError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnswDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnswError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnswDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnswError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnswDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnswError::EmptySwitchPortSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNSW_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnswDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnswError::LatencySloExceeded {
            latency_ns: MAX_SNSW_LATENCY_NS + 1,
            max_ns: MAX_SNSW_LATENCY_NS
        })
    );

    assert_eq!(
        SnswDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&ports[..3])),
        Err(SnswError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNSW-WRONG-PREV-ROOT");
    assert_eq!(
        SnswDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&ports)),
        Err(SnswError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnswDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&ports)),
        Err(SnswError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &ports),
        Err(SnswError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}
