#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snmg, make_test_snmg_node, SnmgDescriptor, SnmgError,
    SnmgLatticePatchNode, SnmgSyndromeLatticeEngine, MAX_SNMG_LATENCY_NS,
    PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER, PROFILE_MWPM_ROTATED_SURFACE_CODE,
    PROFILE_STABILIZER_LATTICE_DECODING_GRAPH, SNMG_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnmgSyndromeLatticeEngine {
    SnmgSyndromeLatticeEngine::new(
        blake3_hash(b"SNMG-INT-MAC-KEY-V1"),
        blake3_hash(b"SNMG-INT-TX-HGEI-V1"),
        blake3_hash(b"SNMG-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage309_snmg_surface_code_lattice_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let patches_e1: Vec<SnmgLatticePatchNode> = (0..4).map(|i| make_test_snmg_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_MWPM_ROTATED_SURFACE_CODE, 1, &patches_e1, 315_000)
        .expect("epoch 1 lattice latch must succeed");
    assert_eq!(wire1.len(), SNMG_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnmgDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&patches_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let patches_e2: Vec<SnmgLatticePatchNode> = (0..7).map(|i| make_test_snmg_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_STABILIZER_LATTICE_DECODING_GRAPH,
            2,
            &patches_e2,
            485_000,
        )
        .expect("epoch 2 lattice latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.lattice_merkle_root,
        derive_merkle_root_snmg(&patches_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnmgDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&patches_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNMG-WRONG-MAC-KEY");
    assert_eq!(
        SnmgDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&patches_e2)),
        Err(SnmgError::InvalidMac)
    );
}

#[test]
fn integration_stage309_snmg_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let patches_e5: Vec<SnmgLatticePatchNode> = (0..3).map(|i| make_test_snmg_node(i, 5)).collect();

    engine
        .execute_and_latch(
            PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER,
            5,
            &patches_e5,
            175_000,
        )
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER,
            5,
            &patches_e5,
            175_000,
        ),
        Err(SnmgError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER,
            4,
            &patches_e5,
            175_000,
        ),
        Err(SnmgError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER,
            6,
            &patches_e5,
            MAX_SNMG_LATENCY_NS + 10,
        ),
        Err(SnmgError::LatencySloExceeded { .. })
    ));

    let patches_e6: Vec<SnmgLatticePatchNode> = (0..3).map(|i| make_test_snmg_node(i, 6)).collect();
    let batch = engine
        .step1_validate_patches(PROFILE_MWPM_ROTATED_SURFACE_CODE, 6, &patches_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 200_000)
        .expect("step2 valid");
    forged_desc.mean_syndrome_graph_weight_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &patches_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage309_snmg_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let patches: Vec<SnmgLatticePatchNode> = (0..6).map(|i| make_test_snmg_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_MWPM_ROTATED_SURFACE_CODE, 1, &patches, 455_000)
        .expect("clean latch must succeed");

    for offset in 0..SNMG_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res =
            SnmgDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&patches));
        assert!(
            res.is_err(),
            "tampering SNMG wire byte offset {offset} must fail verification"
        );
    }
}
