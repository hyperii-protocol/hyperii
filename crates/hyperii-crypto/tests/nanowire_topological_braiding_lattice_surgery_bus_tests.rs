#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snlc, make_test_snlc_node, SnlcDescriptor, SnlcError,
    SnlcLatticeSurgeryBusEngine, SnlcSurgeryBusNode, MAX_SNLC_LATENCY_NS,
    PROFILE_BELL_MEDIATED_TRANSVERSAL_BUS, PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT,
    PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER, SNLC_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnlcLatticeSurgeryBusEngine {
    SnlcLatticeSurgeryBusEngine::new(
        blake3_hash(b"SNLC-INT-MAC-KEY-V1"),
        blake3_hash(b"SNLC-INT-TX-HGEI-V1"),
        blake3_hash(b"SNLC-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage315_snlc_lattice_surgery_bus_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let segs_e1: Vec<SnlcSurgeryBusNode> = (0..4).map(|i| make_test_snlc_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT,
            1,
            &segs_e1,
            315_000,
        )
        .expect("epoch 1 SNLC latch must succeed");
    assert_eq!(wire1.len(), SNLC_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnlcDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&segs_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let segs_e2: Vec<SnlcSurgeryBusNode> = (0..7).map(|i| make_test_snlc_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_BELL_MEDIATED_TRANSVERSAL_BUS, 2, &segs_e2, 460_000)
        .expect("epoch 2 SNLC latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.bus_merkle_root, derive_merkle_root_snlc(&segs_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnlcDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&segs_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNLC-WRONG-MAC-KEY");
    assert_eq!(
        SnlcDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&segs_e2)),
        Err(SnlcError::InvalidMac)
    );
}

#[test]
fn integration_stage315_snlc_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let segs_e5: Vec<SnlcSurgeryBusNode> = (0..3).map(|i| make_test_snlc_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER,
            5,
            &segs_e5,
            180_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER,
            5,
            &segs_e5,
            180_000,
        ),
        Err(SnlcError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER,
            4,
            &segs_e5,
            180_000,
        ),
        Err(SnlcError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER,
            6,
            &segs_e5,
            MAX_SNLC_LATENCY_NS + 10,
        ),
        Err(SnlcError::LatencySloExceeded { .. })
    ));

    let segs_e6: Vec<SnlcSurgeryBusNode> = (0..3).map(|i| make_test_snlc_node(i, 6)).collect();
    let batch = engine
        .step1_validate_segments(PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT, 6, &segs_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 200_000)
        .expect("step2 valid");
    forged_desc.mean_transversal_cnot_fidelity_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &segs_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage315_snlc_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let segs: Vec<SnlcSurgeryBusNode> = (0..6).map(|i| make_test_snlc_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT, 1, &segs, 415_000)
        .expect("clean latch must succeed");

    for offset in 0..SNLC_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnlcDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&segs));
        assert!(
            res.is_err(),
            "tampering SNLC wire byte offset {offset} must fail verification"
        );
    }
}
