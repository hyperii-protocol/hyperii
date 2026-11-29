#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanl, make_test_hanl_node, HanlCislunarRelayEngine, HanlCislunarRelayNode,
    HanlDescriptor, HanlError, HANL_DESCRIPTOR_BYTES, MAX_HANL_LATENCY_NS,
    PROFILE_CISLUNAR_DUAL_HOP_RELAY_MESH, PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
    PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
};

fn build_engine() -> HanlCislunarRelayEngine {
    HanlCislunarRelayEngine::new(
        blake3_hash(b"HANL-INT-MAC-KEY-V1"),
        blake3_hash(b"HANL-INT-TX-HGEI-V1"),
        blake3_hash(b"HANL-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage330_hanl_cislunar_relay_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let relays_e1: Vec<HanlCislunarRelayNode> = (0..4).map(|i| make_test_hanl_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
            1,
            &relays_e1,
            265_000,
        )
        .expect("epoch 1 HANL latch must succeed");
    assert_eq!(wire1.len(), HANL_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        HanlDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&relays_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let relays_e2: Vec<HanlCislunarRelayNode> = (0..7).map(|i| make_test_hanl_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_CISLUNAR_DUAL_HOP_RELAY_MESH, 2, &relays_e2, 395_000)
        .expect("epoch 2 HANL latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.relay_merkle_root, derive_merkle_root_hanl(&relays_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanlDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&relays_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANL-WRONG-MAC-KEY");
    assert_eq!(
        HanlDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&relays_e2)),
        Err(HanlError::InvalidMac)
    );
}

#[test]
fn integration_stage330_hanl_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let relays_e5: Vec<HanlCislunarRelayNode> = (0..3).map(|i| make_test_hanl_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
            5,
            &relays_e5,
            190_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
            5,
            &relays_e5,
            190_000,
        ),
        Err(HanlError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
            4,
            &relays_e5,
            190_000,
        ),
        Err(HanlError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
            6,
            &relays_e5,
            MAX_HANL_LATENCY_NS + 1,
        ),
        Err(HanlError::LatencySloExceeded { .. })
    ));

    let mut bad_relays = relays_e5.clone();
    bad_relays[2].cislunar_link_margin_db_x100 = 1_500;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
            7,
            &bad_relays,
            190_000,
        ),
        Err(HanlError::ThresholdBelowMinimum {
            index: 2,
            field: "cislunar_link_margin_db_x100",
            ..
        })
    ));

    let mut bad_rtt = relays_e5;
    bad_rtt[0].orbital_propagation_rtt_ms = 3_500;
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
            8,
            &bad_rtt,
            190_000,
        ),
        Err(HanlError::RelayOutOfBounds {
            index: 0,
            field: "orbital_propagation_rtt_ms",
            ..
        })
    ));

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage330_hanl_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let relays: Vec<HanlCislunarRelayNode> = (0..5).map(|i| make_test_hanl_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &relays, 275_000)
        .expect("baseline epoch 1 HANL latch");

    for offset in 0..HANL_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            HanlDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&relays))
                .is_err(),
            "byte flip at offset {offset} must fail HANL descriptor verification"
        );
    }
}

#[test]
fn integration_stage330_hanl_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let relays: Vec<HanlCislunarRelayNode> = (0..4).map(|i| make_test_hanl_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &relays, 255_000)
        .expect("baseline latch");

    assert_eq!(
        HanlDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HanlError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HanlDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HanlError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNTD");
    assert_eq!(
        HanlDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HanlError::InvalidMagic(*b"SNTD"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HanlDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HanlError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        HanlDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HanlError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HanlDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HanlError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HanlDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HanlError::EmptyCislunarRelaySet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANL_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HanlDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HanlError::LatencySloExceeded {
            latency_ns: MAX_HANL_LATENCY_NS + 1,
            max_ns: MAX_HANL_LATENCY_NS
        })
    );

    assert_eq!(
        HanlDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&relays[..3])),
        Err(HanlError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANL-WRONG-PREV-ROOT");
    assert_eq!(
        HanlDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&relays)),
        Err(HanlError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HanlDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&relays)),
        Err(HanlError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &relays),
        Err(HanlError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage330_hanl_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let relays: Vec<HanlCislunarRelayNode> = (0..4).map(|i| make_test_hanl_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &relays)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 must succeed");

    desc.rx_target_hgei[31] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &relays),
        Err(HanlError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.rx_target_hgei[31] ^= 0x01;
    desc.keyed_blake3_mac[0] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &relays),
        Err(HanlError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
