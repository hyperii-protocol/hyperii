#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hann, make_test_hann_node, HannDescriptor, HannError,
    HannOccultationNavEngine, HannOccultationNavNode, HANN_DESCRIPTOR_BYTES, MAX_HANN_LATENCY_NS,
    PROFILE_GRAVITY_ASSIST_OCCULTATION_FIX, PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
    PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
};

fn build_engine() -> HannOccultationNavEngine {
    HannOccultationNavEngine::new(
        blake3_hash(b"HANN-INT-MAC-KEY-V1"),
        blake3_hash(b"HANN-INT-TX-HGEI-V1"),
        blake3_hash(b"HANN-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage334_hann_occultation_navigation_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let beacons_e1: Vec<HannOccultationNavNode> =
        (0..4).map(|i| make_test_hann_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
            1,
            &beacons_e1,
            245_000,
        )
        .expect("epoch 1 HANN latch must succeed");
    assert_eq!(wire1.len(), HANN_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        HannDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&beacons_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let beacons_e2: Vec<HannOccultationNavNode> =
        (0..7).map(|i| make_test_hann_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_GRAVITY_ASSIST_OCCULTATION_FIX,
            2,
            &beacons_e2,
            375_000,
        )
        .expect("epoch 2 HANN latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.beacon_merkle_root,
        derive_merkle_root_hann(&beacons_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HannDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&beacons_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANN-WRONG-MAC-KEY");
    assert_eq!(
        HannDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&beacons_e2)),
        Err(HannError::InvalidMac)
    );
}

#[test]
fn integration_stage334_hann_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let beacons_e5: Vec<HannOccultationNavNode> =
        (0..3).map(|i| make_test_hann_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
            5,
            &beacons_e5,
            190_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
            5,
            &beacons_e5,
            190_000
        ),
        Err(HannError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
            4,
            &beacons_e5,
            190_000
        ),
        Err(HannError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
            6,
            &beacons_e5,
            MAX_HANN_LATENCY_NS + 1,
        ),
        Err(HannError::LatencySloExceeded { .. })
    ));

    let mut bad_beacons = beacons_e5.clone();
    bad_beacons[2].nav_beacon_margin_db_x100 = 1_600;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
            7,
            &bad_beacons,
            190_000,
        ),
        Err(HannError::ThresholdBelowMinimum {
            index: 2,
            field: "nav_beacon_margin_db_x100",
            ..
        })
    ));

    let mut high_drift = beacons_e5;
    high_drift[0].heliocentric_clock_drift_ppb = 2_400;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
            8,
            &high_drift,
            190_000,
        ),
        Err(HannError::BeaconOutOfBounds {
            index: 0,
            field: "heliocentric_clock_drift_ppb",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage334_hann_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let beacons: Vec<HannOccultationNavNode> = (0..5).map(|i| make_test_hann_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &beacons, 265_000)
        .expect("baseline epoch 1 HANN latch");

    for offset in 0..HANN_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            HannDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&beacons))
                .is_err(),
            "byte flip at offset {offset} must fail HANN descriptor verification"
        );
    }
}

#[test]
fn integration_stage334_hann_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let beacons: Vec<HannOccultationNavNode> = (0..4).map(|i| make_test_hann_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &beacons, 245_000)
        .expect("baseline latch");

    assert_eq!(
        HannDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HannError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HannDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HannError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );
    assert!(HannDescriptor::verify_bytes(&[0u8; 240], &engine.mac_key(), &genesis, None).is_err());
    assert!(
        HannDescriptor::verify_bytes(&[0xFFu8; 240], &engine.mac_key(), &genesis, None).is_err()
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNFT");
    assert_eq!(
        HannDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HannError::InvalidMagic(*b"SNFT"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HannDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HannError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HannDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HannError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HannDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HannError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HannDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HannError::EmptyOccultationBeaconSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANN_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HannDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HannError::LatencySloExceeded {
            latency_ns: MAX_HANN_LATENCY_NS + 1,
            max_ns: MAX_HANN_LATENCY_NS
        })
    );

    assert_eq!(
        HannDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&beacons[..3])),
        Err(HannError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANN-WRONG-PREV-ROOT");
    assert_eq!(
        HannDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&beacons)),
        Err(HannError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HannDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&beacons)),
        Err(HannError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &beacons),
        Err(HannError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage334_hann_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let beacons: Vec<HannOccultationNavNode> = (0..4).map(|i| make_test_hann_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &beacons)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 must succeed");

    desc.rx_target_hgei[31] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &beacons),
        Err(HannError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.rx_target_hgei[31] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &beacons),
        Err(HannError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[0] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &beacons),
        Err(HannError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
