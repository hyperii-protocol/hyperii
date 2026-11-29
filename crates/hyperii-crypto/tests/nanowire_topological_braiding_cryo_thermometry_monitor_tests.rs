#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_sntd, make_test_sntd_node, SntdCryoThermometryEngine,
    SntdDescriptor, SntdError, SntdThermometryNode, MAX_SNTD_LATENCY_NS,
    PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
    PROFILE_RUTHENIUM_OXIDE_MIXING_CHAMBER_PID, SNTD_DESCRIPTOR_BYTES,
};

fn build_engine() -> SntdCryoThermometryEngine {
    SntdCryoThermometryEngine::new(
        blake3_hash(b"SNTD-INT-MAC-KEY-V1"),
        blake3_hash(b"SNTD-INT-TX-HGEI-V1"),
        blake3_hash(b"SNTD-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage329_sntd_cryo_thermometry_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let sensors_e1: Vec<SntdThermometryNode> = (0..4).map(|i| make_test_sntd_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
            1,
            &sensors_e1,
            230_000,
        )
        .expect("epoch 1 SNTD latch must succeed");
    assert_eq!(wire1.len(), SNTD_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SntdDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&sensors_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let sensors_e2: Vec<SntdThermometryNode> = (0..7).map(|i| make_test_sntd_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_RUTHENIUM_OXIDE_MIXING_CHAMBER_PID,
            2,
            &sensors_e2,
            345_000,
        )
        .expect("epoch 2 SNTD latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.sensor_merkle_root,
        derive_merkle_root_sntd(&sensors_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SntdDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&sensors_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNTD-WRONG-MAC-KEY");
    assert_eq!(
        SntdDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&sensors_e2)),
        Err(SntdError::InvalidMac)
    );
}

#[test]
fn integration_stage329_sntd_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let sensors_e5: Vec<SntdThermometryNode> = (0..3).map(|i| make_test_sntd_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
            5,
            &sensors_e5,
            160_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
            5,
            &sensors_e5,
            160_000,
        ),
        Err(SntdError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
            4,
            &sensors_e5,
            160_000,
        ),
        Err(SntdError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
            6,
            &sensors_e5,
            MAX_SNTD_LATENCY_NS + 1,
        ),
        Err(SntdError::LatencySloExceeded { .. })
    ));

    let mut bad_sensors = sensors_e5.clone();
    bad_sensors[2].drift_compensation_fidelity_ppm = 990_000;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
            7,
            &bad_sensors,
            160_000,
        ),
        Err(SntdError::ThresholdBelowMinimum {
            index: 2,
            field: "drift_compensation_fidelity_ppm",
            ..
        })
    ));

    let mut hot_sensors = sensors_e5;
    hot_sensors[0].mixing_chamber_temp_uk = 45_000;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
            8,
            &hot_sensors,
            160_000,
        ),
        Err(SntdError::SensorOutOfBounds {
            index: 0,
            field: "mixing_chamber_temp_uk",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage329_sntd_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let sensors: Vec<SntdThermometryNode> = (0..5).map(|i| make_test_sntd_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(
            PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
            1,
            &sensors,
            245_000,
        )
        .expect("baseline epoch 1 SNTD latch");

    for offset in 0..SNTD_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            SntdDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&sensors))
                .is_err(),
            "byte flip at offset {offset} must fail SNTD descriptor verification"
        );
    }
}

#[test]
fn integration_stage329_sntd_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let sensors: Vec<SntdThermometryNode> = (0..4).map(|i| make_test_sntd_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
            1,
            &sensors,
            215_000,
        )
        .expect("baseline latch");

    assert_eq!(
        SntdDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SntdError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SntdDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SntdError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANL");
    assert_eq!(
        SntdDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SntdError::InvalidMagic(*b"HANL"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SntdDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SntdError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SntdDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SntdError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SntdDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SntdError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SntdDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SntdError::EmptyThermometrySensorSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNTD_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SntdDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SntdError::LatencySloExceeded {
            latency_ns: MAX_SNTD_LATENCY_NS + 1,
            max_ns: MAX_SNTD_LATENCY_NS
        })
    );

    assert_eq!(
        SntdDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&sensors[..3])),
        Err(SntdError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNTD-WRONG-PREV-ROOT");
    assert_eq!(
        SntdDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&sensors)),
        Err(SntdError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SntdDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&sensors)),
        Err(SntdError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &sensors),
        Err(SntdError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage329_sntd_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let sensors: Vec<SntdThermometryNode> = (0..4).map(|i| make_test_sntd_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, 1, &sensors)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 180_000)
        .expect("step2 must succeed");

    // Corrupting TX or RX HGEI invalidates post-state root before MAC, leaving engine unmutated.
    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &sensors),
        Err(SntdError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    // Fix HGEI, corrupt MAC specifically, verify InvalidMac and zero state mutation.
    desc.tx_master_hgei[0] ^= 0x01;
    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &sensors),
        Err(SntdError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
