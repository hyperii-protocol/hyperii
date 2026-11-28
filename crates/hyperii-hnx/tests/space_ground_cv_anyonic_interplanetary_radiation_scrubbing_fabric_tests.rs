#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hane, make_test_hane_node, HaneDescriptor, HaneError,
    HaneRadiationScrubbingEngine, HaneScrubbingBankNode, HANE_DESCRIPTOR_BYTES,
    MAX_HANE_LATENCY_NS, PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
    PROFILE_SEU_REED_SOLOMON_RECOVERY, PROFILE_TMR_OCCULTATION_MEMORY_SCRUB,
};

fn build_engine() -> HaneRadiationScrubbingEngine {
    HaneRadiationScrubbingEngine::new(
        blake3_hash(b"HANE-INT-MAC-KEY-V1"),
        blake3_hash(b"HANE-INT-TX-HGEI-V1"),
        blake3_hash(b"HANE-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage316_hane_radiation_scrubbing_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let banks_e1: Vec<HaneScrubbingBankNode> = (0..3).map(|i| make_test_hane_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_TMR_OCCULTATION_MEMORY_SCRUB, 1, &banks_e1, 345_000)
        .expect("epoch 1 HANE latch must succeed");
    assert_eq!(wire1.len(), HANE_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HaneDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&banks_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let banks_e2: Vec<HaneScrubbingBankNode> = (0..6).map(|i| make_test_hane_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_SEU_REED_SOLOMON_RECOVERY, 2, &banks_e2, 530_000)
        .expect("epoch 2 HANE latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.scrub_merkle_root, derive_merkle_root_hane(&banks_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HaneDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&banks_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANE-WRONG-MAC-KEY");
    assert_eq!(
        HaneDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&banks_e2)),
        Err(HaneError::InvalidMac)
    );
}

#[test]
fn integration_stage316_hane_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let banks_e4: Vec<HaneScrubbingBankNode> = (0..2).map(|i| make_test_hane_node(i, 4)).collect();

    engine
        .execute_and_latch(
            PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
            4,
            &banks_e4,
            205_000,
        )
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
            4,
            &banks_e4,
            205_000
        ),
        Err(HaneError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
            3,
            &banks_e4,
            205_000
        ),
        Err(HaneError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_RADIATION_STORM_KEY_ZEROIZATION,
            5,
            &banks_e4,
            MAX_HANE_LATENCY_NS + 100,
        ),
        Err(HaneError::LatencySloExceeded { .. })
    ));

    let banks_e5: Vec<HaneScrubbingBankNode> = (0..2).map(|i| make_test_hane_node(i, 5)).collect();
    let batch = engine
        .step1_validate_banks(PROFILE_TMR_OCCULTATION_MEMORY_SCRUB, 5, &banks_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 215_000)
        .expect("step2 valid");
    forged_desc.mean_tmr_scrub_integrity_ppm ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &banks_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage316_hane_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let banks: Vec<HaneScrubbingBankNode> = (0..5).map(|i| make_test_hane_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_TMR_OCCULTATION_MEMORY_SCRUB, 1, &banks, 425_000)
        .expect("clean latch must succeed");

    for offset in 0..HANE_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HaneDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&banks));
        assert!(
            res.is_err(),
            "tampering HANE wire byte offset {offset} must fail verification"
        );
    }
}
