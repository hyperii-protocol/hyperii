#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snqc, make_test_snqc_node, SnqcDescriptor, SnqcError,
    SnqcErrorBudgetGovernorEngine, SnqcGovernorDomainNode, MAX_SNQC_LATENCY_NS,
    PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR, PROFILE_CRYO_ERROR_BUDGET_ARBITRATION,
    PROFILE_DMA_SYNDROME_TELEMETRY_COPROCESSOR, SNQC_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnqcErrorBudgetGovernorEngine {
    SnqcErrorBudgetGovernorEngine::new(
        blake3_hash(b"SNQC-INT-MAC-KEY-V1"),
        blake3_hash(b"SNQC-INT-TX-HGEI-V1"),
        blake3_hash(b"SNQC-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage317_snqc_error_budget_governor_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let doms_e1: Vec<SnqcGovernorDomainNode> = (0..4).map(|i| make_test_snqc_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_CRYO_ERROR_BUDGET_ARBITRATION, 1, &doms_e1, 310_000)
        .expect("epoch 1 SNQC latch must succeed");
    assert_eq!(wire1.len(), SNQC_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnqcDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&doms_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let doms_e2: Vec<SnqcGovernorDomainNode> = (0..7).map(|i| make_test_snqc_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_DMA_SYNDROME_TELEMETRY_COPROCESSOR,
            2,
            &doms_e2,
            455_000,
        )
        .expect("epoch 2 SNQC latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.governor_merkle_root,
        derive_merkle_root_snqc(&doms_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnqcDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&doms_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNQC-WRONG-MAC-KEY");
    assert_eq!(
        SnqcDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&doms_e2)),
        Err(SnqcError::InvalidMac)
    );
}

#[test]
fn integration_stage317_snqc_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let doms_e5: Vec<SnqcGovernorDomainNode> = (0..3).map(|i| make_test_snqc_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR,
            5,
            &doms_e5,
            175_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR,
            5,
            &doms_e5,
            175_000,
        ),
        Err(SnqcError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR,
            4,
            &doms_e5,
            175_000,
        ),
        Err(SnqcError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ADAPTIVE_FIDELITY_THERMAL_GOVERNOR,
            6,
            &doms_e5,
            MAX_SNQC_LATENCY_NS + 10,
        ),
        Err(SnqcError::LatencySloExceeded { .. })
    ));

    let doms_e6: Vec<SnqcGovernorDomainNode> = (0..3).map(|i| make_test_snqc_node(i, 6)).collect();
    let batch = engine
        .step1_validate_domains(PROFILE_CRYO_ERROR_BUDGET_ARBITRATION, 6, &doms_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 195_000)
        .expect("step2 valid");
    forged_desc.mean_error_budget_headroom_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &doms_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage317_snqc_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let doms: Vec<SnqcGovernorDomainNode> = (0..6).map(|i| make_test_snqc_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_CRYO_ERROR_BUDGET_ARBITRATION, 1, &doms, 410_000)
        .expect("clean latch must succeed");

    for offset in 0..SNQC_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnqcDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&doms));
        assert!(
            res.is_err(),
            "tampering SNQC wire byte offset {offset} must fail verification"
        );
    }
}
