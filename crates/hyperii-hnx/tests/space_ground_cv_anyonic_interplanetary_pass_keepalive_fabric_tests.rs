#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hank, make_test_hank_node, HankDescriptor, HankError,
    HankPassKeepaliveEngine, HankPassKeepaliveNode, HANK_DESCRIPTOR_BYTES, MAX_HANK_LATENCY_NS,
    PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK, PROFILE_MULTI_STATION_KEEPALIVE_QUORUM,
    PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
};

fn build_engine() -> HankPassKeepaliveEngine {
    HankPassKeepaliveEngine::new(
        blake3_hash(b"HANK-INT-MAC-KEY-V1"),
        blake3_hash(b"HANK-INT-TX-HGEI-V1"),
        blake3_hash(b"HANK-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage328_hank_pass_keepalive_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let stations_e1: Vec<HankPassKeepaliveNode> =
        (0..4).map(|i| make_test_hank_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
            1,
            &stations_e1,
            270_000,
        )
        .expect("epoch 1 HANK latch must succeed");
    assert_eq!(wire1.len(), HANK_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        HankDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&stations_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let stations_e2: Vec<HankPassKeepaliveNode> =
        (0..7).map(|i| make_test_hank_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_MULTI_STATION_KEEPALIVE_QUORUM,
            2,
            &stations_e2,
            390_000,
        )
        .expect("epoch 2 HANK latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.pass_merkle_root,
        derive_merkle_root_hank(&stations_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HankDescriptor::verify_bytes(
            &wire2,
            &engine.mac_key(),
            &root_after_e1,
            Some(&stations_e2)
        )
        .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANK-WRONG-MAC-KEY");
    assert_eq!(
        HankDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&stations_e2)),
        Err(HankError::InvalidMac)
    );
}

#[test]
fn integration_stage328_hank_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let stations_e5: Vec<HankPassKeepaliveNode> =
        (0..3).map(|i| make_test_hank_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK,
            5,
            &stations_e5,
            195_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK,
            5,
            &stations_e5,
            195_000,
        ),
        Err(HankError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK,
            4,
            &stations_e5,
            195_000,
        ),
        Err(HankError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK,
            6,
            &stations_e5,
            MAX_HANK_LATENCY_NS + 1,
        ),
        Err(HankError::LatencySloExceeded { .. })
    ));

    let mut bad_stations = stations_e5.clone();
    bad_stations[2].handshake_link_margin_db_x100 = 1_500;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK,
            7,
            &bad_stations,
            195_000,
        ),
        Err(HankError::ThresholdBelowMinimum {
            index: 2,
            field: "handshake_link_margin_db_x100",
            ..
        })
    ));

    let mut jittery = stations_e5;
    jittery[0].roundtrip_keepalive_jitter_us = 3_000;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK,
            8,
            &jittery,
            195_000,
        ),
        Err(HankError::StationOutOfBounds {
            index: 0,
            field: "roundtrip_keepalive_jitter_us",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage328_hank_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let stations: Vec<HankPassKeepaliveNode> = (0..5).map(|i| make_test_hank_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(
            PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
            1,
            &stations,
            280_000,
        )
        .expect("baseline epoch 1 HANK latch");

    for offset in 0..HANK_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            HankDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&stations))
                .is_err(),
            "byte flip at offset {offset} must fail HANK descriptor verification"
        );
    }
}

#[test]
fn integration_stage328_hank_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let stations: Vec<HankPassKeepaliveNode> = (0..4).map(|i| make_test_hank_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
            1,
            &stations,
            260_000,
        )
        .expect("baseline latch");

    assert_eq!(
        HankDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HankError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HankDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HankError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNJB");
    assert_eq!(
        HankDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HankError::InvalidMagic(*b"SNJB"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HankDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HankError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HankDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HankError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HankDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HankError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HankDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HankError::EmptyPassStationSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANK_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HankDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HankError::LatencySloExceeded {
            latency_ns: MAX_HANK_LATENCY_NS + 1,
            max_ns: MAX_HANK_LATENCY_NS
        })
    );

    assert_eq!(
        HankDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&stations[..3])),
        Err(HankError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANK-WRONG-PREV-ROOT");
    assert_eq!(
        HankDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&stations)),
        Err(HankError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HankDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&stations)),
        Err(HankError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &stations),
        Err(HankError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage328_hank_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let stations: Vec<HankPassKeepaliveNode> = (0..4).map(|i| make_test_hank_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 1, &stations)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 190_000)
        .expect("step2 must succeed");

    desc.rx_target_hgei[31] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &stations),
        Err(HankError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.rx_target_hgei[31] ^= 0x01;
    desc.keyed_blake3_mac[0] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &stations),
        Err(HankError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
