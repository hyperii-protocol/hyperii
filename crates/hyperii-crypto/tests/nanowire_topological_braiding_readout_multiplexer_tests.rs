#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snqr, make_test_snqr_node, SnqrDescriptor, SnqrError,
    SnqrReadoutMultiplexerEngine, SnqrReadoutNode, MAX_SNQR_LATENCY_NS,
    PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT, PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
    PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION, SNQR_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnqrReadoutMultiplexerEngine {
    SnqrReadoutMultiplexerEngine::new(
        blake3_hash(b"SNQR-INT-MAC-KEY-V1"),
        blake3_hash(b"SNQR-INT-TX-HGEI-V1"),
        blake3_hash(b"SNQR-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage319_snqr_readout_multiplexer_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let res_e1: Vec<SnqrReadoutNode> = (0..4).map(|i| make_test_snqr_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
            1,
            &res_e1,
            290_000,
        )
        .expect("epoch 1 SNQR latch must succeed");
    assert_eq!(wire1.len(), SNQR_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnqrDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&res_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let res_e2: Vec<SnqrReadoutNode> = (0..7).map(|i| make_test_snqr_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_TWPA_QUANTUM_LIMITED_AMPLIFICATION,
            2,
            &res_e2,
            435_000,
        )
        .expect("epoch 2 SNQR latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.resonator_merkle_root,
        derive_merkle_root_snqr(&res_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnqrDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&res_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNQR-WRONG-MAC-KEY");
    assert_eq!(
        SnqrDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&res_e2)),
        Err(SnqrError::InvalidMac)
    );
}

#[test]
fn integration_stage319_snqr_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let res_e5: Vec<SnqrReadoutNode> = (0..3).map(|i| make_test_snqr_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
            5,
            &res_e5,
            175_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
            5,
            &res_e5,
            175_000,
        ),
        Err(SnqrError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
            4,
            &res_e5,
            175_000,
        ),
        Err(SnqrError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_FAST_DISPERSIVE_SYNDROME_DISCRIMINATION,
            6,
            &res_e5,
            MAX_SNQR_LATENCY_NS + 10,
        ),
        Err(SnqrError::LatencySloExceeded { .. })
    ));

    let res_e6: Vec<SnqrReadoutNode> = (0..3).map(|i| make_test_snqr_node(i, 6)).collect();
    let batch = engine
        .step1_validate_resonators(PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT, 6, &res_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 valid");
    forged_desc.mean_resonator_readout_fidelity_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &res_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage319_snqr_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let resonators: Vec<SnqrReadoutNode> = (0..6).map(|i| make_test_snqr_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(
            PROFILE_CRYO_FREQUENCY_MULTIPLEXED_READOUT,
            1,
            &resonators,
            395_000,
        )
        .expect("clean latch must succeed");

    for offset in 0..SNQR_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res =
            SnqrDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&resonators));
        assert!(
            res.is_err(),
            "tampering SNQR wire byte offset {offset} must fail verification"
        );
    }
}
