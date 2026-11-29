#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanm, make_test_hanm_node, HanmDescriptor, HanmError,
    HanmLagrangeMetrologyEngine, HanmLagrangeMetrologyNode, HANM_DESCRIPTOR_BYTES,
    MAX_HANM_LATENCY_NS, PROFILE_EML1_L2_ASTRO_TRUNK_SYNCHRONIZER,
    PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER, PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
};

fn build_engine() -> HanmLagrangeMetrologyEngine {
    HanmLagrangeMetrologyEngine::new(
        blake3_hash(b"HANM-INT-MAC-KEY-V1"),
        blake3_hash(b"HANM-INT-TX-HGEI-V1"),
        blake3_hash(b"HANM-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage332_hanm_lagrange_metrology_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let baselines_e1: Vec<HanmLagrangeMetrologyNode> =
        (0..4).map(|i| make_test_hanm_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
            1,
            &baselines_e1,
            245_000,
        )
        .expect("epoch 1 HANM latch must succeed");
    assert_eq!(wire1.len(), HANM_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        HanmDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&baselines_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let baselines_e2: Vec<HanmLagrangeMetrologyNode> =
        (0..7).map(|i| make_test_hanm_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_EML1_L2_ASTRO_TRUNK_SYNCHRONIZER,
            2,
            &baselines_e2,
            375_000,
        )
        .expect("epoch 2 HANM latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.baseline_merkle_root,
        derive_merkle_root_hanm(&baselines_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanmDescriptor::verify_bytes(
            &wire2,
            &engine.mac_key(),
            &root_after_e1,
            Some(&baselines_e2)
        )
        .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANM-WRONG-MAC-KEY");
    assert_eq!(
        HanmDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&baselines_e2)),
        Err(HanmError::InvalidMac)
    );
}

#[test]
fn integration_stage332_hanm_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let baselines_e5: Vec<HanmLagrangeMetrologyNode> =
        (0..3).map(|i| make_test_hanm_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
            5,
            &baselines_e5,
            190_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
            5,
            &baselines_e5,
            190_000,
        ),
        Err(HanmError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
            4,
            &baselines_e5,
            190_000,
        ),
        Err(HanmError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
            6,
            &baselines_e5,
            MAX_HANM_LATENCY_NS + 1,
        ),
        Err(HanmError::LatencySloExceeded { .. })
    ));

    let mut bad_baselines = baselines_e5.clone();
    bad_baselines[2].metrology_snr_db_x100 = 1_850;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
            7,
            &bad_baselines,
            190_000,
        ),
        Err(HanmError::ThresholdBelowMinimum {
            index: 2,
            field: "metrology_snr_db_x100",
            ..
        })
    ));

    let mut high_drift = baselines_e5;
    high_drift[0].range_drift_um_per_s = 1_200;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
            8,
            &high_drift,
            190_000,
        ),
        Err(HanmError::MetrologyOutOfBounds {
            index: 0,
            field: "range_drift_um_per_s",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage332_hanm_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let baselines: Vec<HanmLagrangeMetrologyNode> =
        (0..5).map(|i| make_test_hanm_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(
            PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
            1,
            &baselines,
            265_000,
        )
        .expect("baseline epoch 1 HANM latch");

    for offset in 0..HANM_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            HanmDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&baselines))
                .is_err(),
            "byte flip at offset {offset} must fail HANM descriptor verification"
        );
    }
}

#[test]
fn integration_stage332_hanm_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let baselines: Vec<HanmLagrangeMetrologyNode> =
        (0..4).map(|i| make_test_hanm_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
            1,
            &baselines,
            245_000,
        )
        .expect("baseline latch");

    assert_eq!(
        HanmDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HanmError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HanmDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HanmError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );
    assert!(HanmDescriptor::verify_bytes(&[0u8; 240], &engine.mac_key(), &genesis, None).is_err());

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNVD");
    assert_eq!(
        HanmDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HanmError::InvalidMagic(*b"SNVD"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HanmDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HanmError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HanmDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HanmError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HanmDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HanmError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HanmDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HanmError::EmptyMetrologyBaselineSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANM_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HanmDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HanmError::LatencySloExceeded {
            latency_ns: MAX_HANM_LATENCY_NS + 1,
            max_ns: MAX_HANM_LATENCY_NS
        })
    );

    assert_eq!(
        HanmDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&baselines[..3])),
        Err(HanmError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANM-WRONG-PREV-ROOT");
    assert_eq!(
        HanmDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&baselines)),
        Err(HanmError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HanmDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&baselines)),
        Err(HanmError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &baselines),
        Err(HanmError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage332_hanm_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let baselines: Vec<HanmLagrangeMetrologyNode> =
        (0..4).map(|i| make_test_hanm_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 1, &baselines)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 must succeed");

    desc.rx_target_hgei[31] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &baselines),
        Err(HanmError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.rx_target_hgei[31] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &baselines),
        Err(HanmError::InvalidPostStateRoot)
    );
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[0] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &baselines),
        Err(HanmError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
