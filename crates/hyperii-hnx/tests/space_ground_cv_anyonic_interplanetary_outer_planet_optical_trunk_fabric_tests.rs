#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hano, make_test_hano_node, HanoDescriptor, HanoError,
    HanoOuterPlanetTrunkEngine, HanoOuterPlanetTrunkNode, HANO_DESCRIPTOR_BYTES,
    MAX_HANO_LATENCY_NS, PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
    PROFILE_OUTER_SYSTEM_STORE_FORWARD_RELAY, PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
};

fn build_engine() -> HanoOuterPlanetTrunkEngine {
    HanoOuterPlanetTrunkEngine::new(
        blake3_hash(b"HANO-INT-MAC-KEY-V1"),
        blake3_hash(b"HANO-INT-TX-HGEI-V1"),
        blake3_hash(b"HANO-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage336_hano_outer_planet_trunk_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let trunks_e1: Vec<HanoOuterPlanetTrunkNode> =
        (0..4).map(|i| make_test_hano_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
            1,
            &trunks_e1,
            245_000,
        )
        .expect("epoch 1 HANO latch must succeed");
    assert_eq!(wire1.len(), HANO_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        HanoDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&trunks_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let trunks_e2: Vec<HanoOuterPlanetTrunkNode> =
        (0..7).map(|i| make_test_hano_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_OUTER_SYSTEM_STORE_FORWARD_RELAY,
            2,
            &trunks_e2,
            375_000,
        )
        .expect("epoch 2 HANO latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.trunk_merkle_root, derive_merkle_root_hano(&trunks_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanoDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&trunks_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANO-WRONG-MAC-KEY");
    assert_eq!(
        HanoDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&trunks_e2)),
        Err(HanoError::InvalidMac)
    );
}

#[test]
fn integration_stage336_hano_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let trunks_e5: Vec<HanoOuterPlanetTrunkNode> =
        (0..3).map(|i| make_test_hano_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
            5,
            &trunks_e5,
            190_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
            5,
            &trunks_e5,
            190_000,
        ),
        Err(HanoError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
            4,
            &trunks_e5,
            190_000,
        ),
        Err(HanoError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
            6,
            &trunks_e5,
            MAX_HANO_LATENCY_NS + 1,
        ),
        Err(HanoError::LatencySloExceeded { .. })
    ));

    let mut bad_trunks = trunks_e5.clone();
    bad_trunks[2].deep_space_trunk_margin_db_x100 = 1_500;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
            7,
            &bad_trunks,
            190_000,
        ),
        Err(HanoError::ThresholdBelowMinimum {
            index: 2,
            field: "deep_space_trunk_margin_db_x100",
            ..
        })
    ));

    let mut noisy_trunks = trunks_e5;
    noisy_trunks[0].burst_ppm_timing_skew_ps = 3_000;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
            8,
            &noisy_trunks,
            190_000,
        ),
        Err(HanoError::TrunkOutOfBounds {
            index: 0,
            field: "burst_ppm_timing_skew_ps",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage336_hano_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let trunks: Vec<HanoOuterPlanetTrunkNode> = (0..5).map(|i| make_test_hano_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(
            PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
            1,
            &trunks,
            265_000,
        )
        .expect("baseline epoch 1 HANO latch");

    for offset in 0..HANO_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            HanoDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&trunks))
                .is_err(),
            "byte flip at offset {offset} must fail HANO descriptor verification"
        );
    }
}

#[test]
fn integration_stage336_hano_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let trunks: Vec<HanoOuterPlanetTrunkNode> = (0..4).map(|i| make_test_hano_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
            1,
            &trunks,
            245_000,
        )
        .expect("baseline latch");

    assert_eq!(
        HanoDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HanoError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HanoDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HanoError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );
    assert!(HanoDescriptor::verify_bytes(&[0u8; 240], &engine.mac_key(), &genesis, None).is_err());
    assert!(
        HanoDescriptor::verify_bytes(&[0xFFu8; 240], &engine.mac_key(), &genesis, None).is_err()
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNDR");
    assert_eq!(
        HanoDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HanoError::InvalidMagic(*b"SNDR"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HanoDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HanoError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HanoDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HanoError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HanoDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HanoError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HanoDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HanoError::EmptyOuterPlanetTrunkSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANO_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HanoDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HanoError::LatencySloExceeded {
            latency_ns: MAX_HANO_LATENCY_NS + 1,
            max_ns: MAX_HANO_LATENCY_NS
        })
    );

    assert_eq!(
        HanoDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&trunks[..3])),
        Err(HanoError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANO-WRONG-PREV-ROOT");
    assert_eq!(
        HanoDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&trunks)),
        Err(HanoError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HanoDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&trunks)),
        Err(HanoError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &trunks),
        Err(HanoError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage336_hano_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let trunks: Vec<HanoOuterPlanetTrunkNode> = (0..4).map(|i| make_test_hano_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK, 1, &trunks)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 must succeed");

    desc.rx_target_hgei[31] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &trunks),
        Err(HanoError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.rx_target_hgei[31] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &trunks),
        Err(HanoError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[0] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &trunks),
        Err(HanoError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
