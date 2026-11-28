#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snfr, make_test_snfr_node, SnfrDescriptor, SnfrError,
    SnfrFluxonLaneNode, SnfrFluxonSequencerEngine, MAX_SNFR_LATENCY_NS,
    PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET, PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION,
    PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING, SNFR_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnfrFluxonSequencerEngine {
    SnfrFluxonSequencerEngine::new(
        blake3_hash(b"SNFR-INT-MAC-KEY-V1"),
        blake3_hash(b"SNFR-INT-TX-HGEI-V1"),
        blake3_hash(b"SNFR-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage321_snfr_cryo_fluxon_sequencer_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let lanes_e1: Vec<SnfrFluxonLaneNode> = (0..4).map(|i| make_test_snfr_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
            1,
            &lanes_e1,
            280_000,
        )
        .expect("epoch 1 SNFR latch must succeed");
    assert_eq!(wire1.len(), SNFR_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnfrDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&lanes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let lanes_e2: Vec<SnfrFluxonLaneNode> = (0..7).map(|i| make_test_snfr_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_RSFQ_PHASE_SLIP_SYNCHRONIZATION,
            2,
            &lanes_e2,
            420_000,
        )
        .expect("epoch 2 SNFR latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.lane_merkle_root, derive_merkle_root_snfr(&lanes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnfrDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&lanes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNFR-WRONG-MAC-KEY");
    assert_eq!(
        SnfrDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&lanes_e2)),
        Err(SnfrError::InvalidMac)
    );
}

#[test]
fn integration_stage321_snfr_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let lanes_e5: Vec<SnfrFluxonLaneNode> = (0..3).map(|i| make_test_snfr_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET,
            5,
            &lanes_e5,
            175_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET,
            5,
            &lanes_e5,
            175_000,
        ),
        Err(SnfrError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET,
            4,
            &lanes_e5,
            175_000,
        ),
        Err(SnfrError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_CRYO_BUS_FLUXON_ISOLATION_RESET,
            6,
            &lanes_e5,
            MAX_SNFR_LATENCY_NS + 10,
        ),
        Err(SnfrError::LatencySloExceeded { .. })
    ));

    let lanes_e6: Vec<SnfrFluxonLaneNode> = (0..3).map(|i| make_test_snfr_node(i, 6)).collect();
    let batch = engine
        .step1_validate_lanes(PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING, 6, &lanes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 valid");
    forged_desc.mean_sfq_pulse_timing_fidelity_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &lanes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage321_snfr_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let lanes: Vec<SnfrFluxonLaneNode> = (0..6).map(|i| make_test_snfr_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(
            PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
            1,
            &lanes,
            390_000,
        )
        .expect("clean latch must succeed");

    for offset in 0..SNFR_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnfrDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&lanes));
        assert!(
            res.is_err(),
            "tampering SNFR wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage321_snfr_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let lanes: Vec<SnfrFluxonLaneNode> = (0..4).map(|i| make_test_snfr_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_SFQ_FLUXON_RAPID_PULSE_SEQUENCING,
            1,
            &lanes,
            285_000,
        )
        .expect("epoch 1 latch");

    assert_eq!(
        SnfrDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(SnfrError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        SnfrDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(SnfrError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"HANH");
    assert_eq!(
        SnfrDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(SnfrError::InvalidMagic(*b"HANH"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnfrDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnfrError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnfrDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnfrError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnfrDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnfrError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnfrDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnfrError::EmptyFluxonLaneSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNFR_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnfrDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnfrError::LatencySloExceeded {
            latency_ns: MAX_SNFR_LATENCY_NS + 1,
            max_ns: MAX_SNFR_LATENCY_NS
        })
    );

    assert_eq!(
        SnfrDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&lanes[..3])),
        Err(SnfrError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNFR-WRONG-PREV-ROOT");
    assert_eq!(
        SnfrDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&lanes)),
        Err(SnfrError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnfrDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&lanes)),
        Err(SnfrError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &lanes),
        Err(SnfrError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}
