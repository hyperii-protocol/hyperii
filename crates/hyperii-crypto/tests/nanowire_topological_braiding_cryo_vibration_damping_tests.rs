#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snvd, make_test_snvd_node, SnvdCryoVibrationDampingEngine,
    SnvdDescriptor, SnvdError, SnvdVibrationNode, MAX_SNVD_LATENCY_NS,
    PROFILE_MASS_SPRING_CRYOSTAT_DAMPER, PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
    PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, SNVD_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnvdCryoVibrationDampingEngine {
    SnvdCryoVibrationDampingEngine::new(
        blake3_hash(b"SNVD-INT-MAC-KEY-V1"),
        blake3_hash(b"SNVD-INT-TX-HGEI-V1"),
        blake3_hash(b"SNVD-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage331_snvd_cryo_vibration_damping_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let dampers_e1: Vec<SnvdVibrationNode> = (0..4).map(|i| make_test_snvd_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
            1,
            &dampers_e1,
            215_000,
        )
        .expect("epoch 1 SNVD latch must succeed");
    assert_eq!(wire1.len(), SNVD_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnvdDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&dampers_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let dampers_e2: Vec<SnvdVibrationNode> = (0..7).map(|i| make_test_snvd_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_MASS_SPRING_CRYOSTAT_DAMPER, 2, &dampers_e2, 325_000)
        .expect("epoch 2 SNVD latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.damper_merkle_root,
        derive_merkle_root_snvd(&dampers_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnvdDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&dampers_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNVD-WRONG-MAC-KEY");
    assert_eq!(
        SnvdDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&dampers_e2)),
        Err(SnvdError::InvalidMac)
    );
}

#[test]
fn integration_stage331_snvd_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let dampers_e5: Vec<SnvdVibrationNode> = (0..3).map(|i| make_test_snvd_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
            5,
            &dampers_e5,
            160_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
            5,
            &dampers_e5,
            160_000
        ),
        Err(SnvdError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
            4,
            &dampers_e5,
            160_000
        ),
        Err(SnvdError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
            6,
            &dampers_e5,
            MAX_SNVD_LATENCY_NS + 1,
        ),
        Err(SnvdError::LatencySloExceeded { .. })
    ));

    let mut bad_dampers = dampers_e5.clone();
    bad_dampers[2].piezo_damping_fidelity_ppm = 990_000;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
            7,
            &bad_dampers,
            160_000
        ),
        Err(SnvdError::ThresholdBelowMinimum {
            index: 2,
            field: "piezo_damping_fidelity_ppm",
            ..
        })
    ));

    let mut noisy_dampers = dampers_e5;
    noisy_dampers[0].residual_displacement_pm = 2_400;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
            8,
            &noisy_dampers,
            160_000
        ),
        Err(SnvdError::DamperOutOfBounds {
            index: 0,
            field: "residual_displacement_pm",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage331_snvd_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let dampers: Vec<SnvdVibrationNode> = (0..5).map(|i| make_test_snvd_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(
            PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
            1,
            &dampers,
            245_000,
        )
        .expect("baseline epoch 1 SNVD latch");

    for offset in 0..SNVD_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            SnvdDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&dampers))
                .is_err(),
            "byte flip at offset {offset} must fail SNVD descriptor verification"
        );
    }
}

#[test]
fn integration_stage331_snvd_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let dampers: Vec<SnvdVibrationNode> = (0..4).map(|i| make_test_snvd_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
            1,
            &dampers,
            215_000,
        )
        .expect("baseline latch");

    assert_eq!(
        SnvdDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SnvdError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SnvdDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SnvdError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );
    assert!(SnvdDescriptor::verify_bytes(&[0u8; 240], &engine.mac_key(), &genesis, None).is_err());

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANM");
    assert_eq!(
        SnvdDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SnvdError::InvalidMagic(*b"HANM"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnvdDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnvdError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnvdDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnvdError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnvdDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnvdError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnvdDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnvdError::EmptyVibrationDamperSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNVD_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnvdDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnvdError::LatencySloExceeded {
            latency_ns: MAX_SNVD_LATENCY_NS + 1,
            max_ns: MAX_SNVD_LATENCY_NS
        })
    );

    assert_eq!(
        SnvdDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&dampers[..3])),
        Err(SnvdError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNVD-WRONG-PREV-ROOT");
    assert_eq!(
        SnvdDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&dampers)),
        Err(SnvdError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnvdDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&dampers)),
        Err(SnvdError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &dampers),
        Err(SnvdError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage331_snvd_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let dampers: Vec<SnvdVibrationNode> = (0..4).map(|i| make_test_snvd_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 1, &dampers)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 180_000)
        .expect("step2 must succeed");

    // Corrupting TX or RX HGEI or swapping endpoints invalidates post-state root before MAC, leaving engine unmutated.
    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &dampers),
        Err(SnvdError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &dampers),
        Err(SnvdError::InvalidPostStateRoot)
    );
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &dampers),
        Err(SnvdError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
