#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanh, make_test_hanh_node, HanhBeamTerminalNode, HanhDescriptor, HanhError,
    HanhFineBeamAcquisitionEngine, HANH_DESCRIPTOR_BYTES, MAX_HANH_LATENCY_NS,
    PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION, PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK,
    PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
};

fn build_engine() -> HanhFineBeamAcquisitionEngine {
    HanhFineBeamAcquisitionEngine::new(
        blake3_hash(b"HANH-INT-MAC-KEY-V1"),
        blake3_hash(b"HANH-INT-TX-HGEI-V1"),
        blake3_hash(b"HANH-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage322_hanh_fine_beam_acquisition_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let terms_e1: Vec<HanhBeamTerminalNode> = (0..3).map(|i| make_test_hanh_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
            1,
            &terms_e1,
            325_000,
        )
        .expect("epoch 1 HANH latch must succeed");
    assert_eq!(wire1.len(), HANH_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HanhDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&terms_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let terms_e2: Vec<HanhBeamTerminalNode> = (0..6).map(|i| make_test_hanh_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_INTERPLANETARY_BEACON_ACQUISITION_LOCK,
            2,
            &terms_e2,
            510_000,
        )
        .expect("epoch 2 HANH latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(
        desc2.terminal_merkle_root,
        derive_merkle_root_hanh(&terms_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanhDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&terms_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANH-WRONG-MAC-KEY");
    assert_eq!(
        HanhDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&terms_e2)),
        Err(HanhError::InvalidMac)
    );
}

#[test]
fn integration_stage322_hanh_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let terms_e4: Vec<HanhBeamTerminalNode> = (0..2).map(|i| make_test_hanh_node(i, 4)).collect();

    engine
        .execute_and_latch(
            PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION,
            4,
            &terms_e4,
            200_000,
        )
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION,
            4,
            &terms_e4,
            200_000,
        ),
        Err(HanhError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION,
            3,
            &terms_e4,
            200_000,
        ),
        Err(HanhError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_CLOSED_LOOP_FSM_POINTING_STABILIZATION,
            5,
            &terms_e4,
            MAX_HANH_LATENCY_NS + 100,
        ),
        Err(HanhError::LatencySloExceeded { .. })
    ));

    let terms_e5: Vec<HanhBeamTerminalNode> = (0..2).map(|i| make_test_hanh_node(i, 5)).collect();
    let batch = engine
        .step1_validate_terminals(PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING, 5, &terms_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 210_000)
        .expect("step2 valid");
    forged_desc.mean_pointing_lock_stability_ppm ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &terms_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage322_hanh_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let terminals: Vec<HanhBeamTerminalNode> = (0..5).map(|i| make_test_hanh_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(
            PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
            1,
            &terminals,
            405_000,
        )
        .expect("clean latch must succeed");

    for offset in 0..HANH_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res =
            HanhDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&terminals));
        assert!(
            res.is_err(),
            "tampering HANH wire byte offset {offset} must fail verification"
        );
    }
}

#[test]
fn integration_stage322_hanh_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let terminals: Vec<HanhBeamTerminalNode> = (0..4).map(|i| make_test_hanh_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(
            PROFILE_SUB_MICRORADIAN_FINE_BEAM_TRACKING,
            1,
            &terminals,
            325_000,
        )
        .expect("epoch 1 latch");

    assert_eq!(
        HanhDescriptor::verify_bytes(&wire[..239], &engine.mac_key(), &genesis, None),
        Err(HanhError::InvalidLength {
            expected: 240,
            actual: 239
        })
    );
    let mut over = wire.to_vec();
    over.push(0);
    assert_eq!(
        HanhDescriptor::verify_bytes(&over, &engine.mac_key(), &genesis, None),
        Err(HanhError::InvalidLength {
            expected: 240,
            actual: 241
        })
    );

    let mut bad_magic = wire;
    bad_magic[0..4].copy_from_slice(b"SNFR");
    assert_eq!(
        HanhDescriptor::verify_bytes(&bad_magic, &engine.mac_key(), &genesis, None),
        Err(HanhError::InvalidMagic(*b"SNFR"))
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        HanhDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(HanhError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x02;
    assert_eq!(
        HanhDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(HanhError::InvalidFlags(0x02))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        HanhDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(HanhError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        HanhDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(HanhError::EmptyBeamTerminalSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_HANH_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        HanhDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(HanhError::LatencySloExceeded {
            latency_ns: MAX_HANH_LATENCY_NS + 1,
            max_ns: MAX_HANH_LATENCY_NS
        })
    );

    assert_eq!(
        HanhDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&terminals[..3])),
        Err(HanhError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"HANH-WRONG-PREV-ROOT");
    assert_eq!(
        HanhDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&terminals)),
        Err(HanhError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        HanhDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&terminals)),
        Err(HanhError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &terminals),
        Err(HanhError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_frames(), 1);
}
