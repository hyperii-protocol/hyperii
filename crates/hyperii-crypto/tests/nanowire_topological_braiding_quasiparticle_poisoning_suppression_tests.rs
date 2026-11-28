#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snmx, make_test_snmx_node, SnmxDescriptor, SnmxError,
    SnmxPoisoningGuardNode, SnmxPoisoningSuppressionEngine, MAX_SNMX_LATENCY_NS,
    PROFILE_PARITY_LIFETIME_FLUX_LOCK, PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD,
    PROFILE_SUBGAP_CONDUCTION_SUPPRESSION, SNMX_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnmxPoisoningSuppressionEngine {
    SnmxPoisoningSuppressionEngine::new(
        blake3_hash(b"SNMX-INT-MAC-KEY-V1"),
        blake3_hash(b"SNMX-INT-TX-HGEI-V1"),
        blake3_hash(b"SNMX-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage303_snmx_quasiparticle_suppression_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnmxPoisoningGuardNode> = (0..4).map(|i| make_test_snmx_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD,
            1,
            &nodes_e1,
            340_000,
        )
        .expect("epoch 1 suppression latch must succeed");
    assert_eq!(wire1.len(), SNMX_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnmxDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<SnmxPoisoningGuardNode> = (0..7).map(|i| make_test_snmx_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_PARITY_LIFETIME_FLUX_LOCK, 2, &nodes_e2, 510_000)
        .expect("epoch 2 suppression latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.watchdog_merkle_root,
        derive_merkle_root_snmx(&nodes_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnmxDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    // Wrong key rejection must also hold
    let wrong_key = blake3_hash(b"SNMX-WRONG-MAC-KEY");
    assert_eq!(
        SnmxDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(SnmxError::InvalidMac)
    );
}

#[test]
fn integration_stage303_snmx_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<SnmxPoisoningGuardNode> = (0..3).map(|i| make_test_snmx_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_SUBGAP_CONDUCTION_SUPPRESSION, 5, &nodes_e5, 190_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_SUBGAP_CONDUCTION_SUPPRESSION, 5, &nodes_e5, 190_000),
        Err(SnmxError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_SUBGAP_CONDUCTION_SUPPRESSION, 4, &nodes_e5, 190_000),
        Err(SnmxError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_SUBGAP_CONDUCTION_SUPPRESSION,
            6,
            &nodes_e5,
            MAX_SNMX_LATENCY_NS + 10,
        ),
        Err(SnmxError::LatencySloExceeded { .. })
    ));

    // Corrupting step2 -> step3 state must not advance epoch
    let nodes_e6: Vec<SnmxPoisoningGuardNode> = (0..3).map(|i| make_test_snmx_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 200_000)
        .expect("step2 valid");
    forged_desc.mean_poisoning_rate_hz ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage303_snmx_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnmxPoisoningGuardNode> = (0..6).map(|i| make_test_snmx_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_QUASIPARTICLE_PHONON_TRAP_SHIELD, 1, &nodes, 480_000)
        .expect("clean latch must succeed");

    for offset in 0..SNMX_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnmxDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering SNMX wire byte offset {offset} must fail verification"
        );
    }
}
