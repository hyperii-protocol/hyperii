#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snmz, make_test_snmz_node, SnmzDescriptor, SnmzError,
    SnmzMicrowaveLineNode, SnmzMicrowaveShieldingEngine, MAX_SNMZ_LATENCY_NS,
    PROFILE_COPLANAR_RF_DRIVE_SHIELDING, PROFILE_DRAG_PULSE_ENVELOPE_SHAPER,
    PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION, SNMZ_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnmzMicrowaveShieldingEngine {
    SnmzMicrowaveShieldingEngine::new(
        blake3_hash(b"SNMZ-INT-MAC-KEY-V1"),
        blake3_hash(b"SNMZ-INT-TX-HGEI-V1"),
        blake3_hash(b"SNMZ-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage307_snmz_microwave_shielding_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let lines_e1: Vec<SnmzMicrowaveLineNode> = (0..4).map(|i| make_test_snmz_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_COPLANAR_RF_DRIVE_SHIELDING, 1, &lines_e1, 325_000)
        .expect("epoch 1 RF shielding latch must succeed");
    assert_eq!(wire1.len(), SNMZ_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnmzDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&lines_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let lines_e2: Vec<SnmzMicrowaveLineNode> = (0..7).map(|i| make_test_snmz_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_DRAG_PULSE_ENVELOPE_SHAPER, 2, &lines_e2, 495_000)
        .expect("epoch 2 RF shielding latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.microwave_merkle_root,
        derive_merkle_root_snmz(&lines_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnmzDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&lines_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNMZ-WRONG-MAC-KEY");
    assert_eq!(
        SnmzDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&lines_e2)),
        Err(SnmzError::InvalidMac)
    );
}

#[test]
fn integration_stage307_snmz_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let lines_e5: Vec<SnmzMicrowaveLineNode> = (0..3).map(|i| make_test_snmz_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION, 5, &lines_e5, 185_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION, 5, &lines_e5, 185_000),
        Err(SnmzError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION, 4, &lines_e5, 185_000),
        Err(SnmzError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_IQ_MUX_LEAKAGE_SUPPRESSION,
            6,
            &lines_e5,
            MAX_SNMZ_LATENCY_NS + 10,
        ),
        Err(SnmzError::LatencySloExceeded { .. })
    ));

    let lines_e6: Vec<SnmzMicrowaveLineNode> = (0..3).map(|i| make_test_snmz_node(i, 6)).collect();
    let batch = engine
        .step1_validate_lines(PROFILE_COPLANAR_RF_DRIVE_SHIELDING, 6, &lines_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 210_000)
        .expect("step2 valid");
    forged_desc.mean_drive_crosstalk_suppression_db_x100 ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &lines_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage307_snmz_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let lines: Vec<SnmzMicrowaveLineNode> = (0..6).map(|i| make_test_snmz_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_COPLANAR_RF_DRIVE_SHIELDING, 1, &lines, 465_000)
        .expect("clean latch must succeed");

    for offset in 0..SNMZ_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnmzDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&lines));
        assert!(
            res.is_err(),
            "tampering SNMZ wire byte offset {offset} must fail verification"
        );
    }
}
