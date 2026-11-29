#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snft, make_test_snft_node, SnftCryoFluxTrappingShieldEngine,
    SnftDescriptor, SnftError, SnftFluxShieldNode, MAX_SNFT_LATENCY_NS,
    PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING, PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
    PROFILE_MUMETAL_MEISSNER_FLUX_SHIELD, SNFT_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnftCryoFluxTrappingShieldEngine {
    SnftCryoFluxTrappingShieldEngine::new(
        blake3_hash(b"SNFT-INT-MAC-KEY-V1"),
        blake3_hash(b"SNFT-INT-TX-HGEI-V1"),
        blake3_hash(b"SNFT-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage333_snft_cryo_flux_trapping_shield_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let shields_e1: Vec<SnftFluxShieldNode> = (0..4).map(|i| make_test_snft_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK,
            1,
            &shields_e1,
            215_000,
        )
        .expect("epoch 1 SNFT latch must succeed");
    assert_eq!(wire1.len(), SNFT_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnftDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&shields_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let shields_e2: Vec<SnftFluxShieldNode> = (0..7).map(|i| make_test_snft_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_MUMETAL_MEISSNER_FLUX_SHIELD,
            2,
            &shields_e2,
            330_000,
        )
        .expect("epoch 2 SNFT latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.shield_merkle_root,
        derive_merkle_root_snft(&shields_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnftDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&shields_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNFT-WRONG-MAC-KEY");
    assert_eq!(
        SnftDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&shields_e2)),
        Err(SnftError::InvalidMac)
    );
}

#[test]
fn integration_stage333_snft_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let shields_e5: Vec<SnftFluxShieldNode> = (0..3).map(|i| make_test_snft_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
            5,
            &shields_e5,
            160_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
            5,
            &shields_e5,
            160_000
        ),
        Err(SnftError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
            4,
            &shields_e5,
            160_000
        ),
        Err(SnftError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
            6,
            &shields_e5,
            MAX_SNFT_LATENCY_NS + 1,
        ),
        Err(SnftError::LatencySloExceeded { .. })
    ));

    let mut bad_shields = shields_e5.clone();
    bad_shields[2].cryopump_adsorption_efficiency_ppm = 990_000;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
            7,
            &bad_shields,
            160_000,
        ),
        Err(SnftError::ThresholdBelowMinimum {
            index: 2,
            field: "cryopump_adsorption_efficiency_ppm",
            ..
        })
    ));

    let mut noisy_shields = shields_e5;
    noisy_shields[0].cryo_chamber_pressure_upascal = 750;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ABRIKOSOV_MOAT_VORTEX_PINNING,
            8,
            &noisy_shields,
            160_000,
        ),
        Err(SnftError::ShieldOutOfBounds {
            index: 0,
            field: "cryo_chamber_pressure_upascal",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage333_snft_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let shields: Vec<SnftFluxShieldNode> = (0..5).map(|i| make_test_snft_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &shields, 245_000)
        .expect("baseline epoch 1 SNFT latch");

    for offset in 0..SNFT_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            SnftDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&shields))
                .is_err(),
            "byte flip at offset {offset} must fail SNFT descriptor verification"
        );
    }
}

#[test]
fn integration_stage333_snft_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let shields: Vec<SnftFluxShieldNode> = (0..4).map(|i| make_test_snft_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &shields, 215_000)
        .expect("baseline latch");

    assert_eq!(
        SnftDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SnftError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SnftDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SnftError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );
    assert!(SnftDescriptor::verify_bytes(&[0u8; 240], &engine.mac_key(), &genesis, None).is_err());
    assert!(
        SnftDescriptor::verify_bytes(&[0xFFu8; 240], &engine.mac_key(), &genesis, None).is_err()
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANN");
    assert_eq!(
        SnftDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SnftError::InvalidMagic(*b"HANN"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnftDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnftError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnftDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnftError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnftDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnftError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnftDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnftError::EmptyFluxShieldSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNFT_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnftDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnftError::LatencySloExceeded {
            latency_ns: MAX_SNFT_LATENCY_NS + 1,
            max_ns: MAX_SNFT_LATENCY_NS
        })
    );

    assert_eq!(
        SnftDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&shields[..3])),
        Err(SnftError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNFT-WRONG-PREV-ROOT");
    assert_eq!(
        SnftDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&shields)),
        Err(SnftError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnftDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&shields)),
        Err(SnftError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &shields),
        Err(SnftError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage333_snft_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let shields: Vec<SnftFluxShieldNode> = (0..4).map(|i| make_test_snft_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_CRYOPUMP_SORPTION_VACUUM_LOCK, 1, &shields)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 180_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &shields),
        Err(SnftError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &shields),
        Err(SnftError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &shields),
        Err(SnftError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
