#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snbp, make_test_snbp_node, SnbpBurstDecoderEngine,
    SnbpBurstNode, SnbpDescriptor, SnbpError, MAX_SNBP_LATENCY_NS,
    PROFILE_BELIEF_PROPAGATION_OSD_BURST, PROFILE_COSMIC_RAY_BURST_ISOLATION,
    PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER, SNBP_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnbpBurstDecoderEngine {
    SnbpBurstDecoderEngine::new(
        blake3_hash(b"SNBP-INT-MAC-KEY-V1"),
        blake3_hash(b"SNBP-INT-TX-HGEI-V1"),
        blake3_hash(b"SNBP-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage311_snbp_burst_decoder_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnbpBurstNode> = (0..4).map(|i| make_test_snbp_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_BELIEF_PROPAGATION_OSD_BURST, 1, &nodes_e1, 325_000)
        .expect("epoch 1 SNBP latch must succeed");
    assert_eq!(wire1.len(), SNBP_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnbpDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<SnbpBurstNode> = (0..7).map(|i| make_test_snbp_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_COSMIC_RAY_BURST_ISOLATION, 2, &nodes_e2, 470_000)
        .expect("epoch 2 SNBP latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.burst_merkle_root, derive_merkle_root_snbp(&nodes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnbpDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNBP-WRONG-MAC-KEY");
    assert_eq!(
        SnbpDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(SnbpError::InvalidMac)
    );
}

#[test]
fn integration_stage311_snbp_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<SnbpBurstNode> = (0..3).map(|i| make_test_snbp_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER, 5, &nodes_e5, 185_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER, 5, &nodes_e5, 185_000),
        Err(SnbpError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER, 4, &nodes_e5, 185_000),
        Err(SnbpError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER,
            6,
            &nodes_e5,
            MAX_SNBP_LATENCY_NS + 10,
        ),
        Err(SnbpError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<SnbpBurstNode> = (0..3).map(|i| make_test_snbp_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_BELIEF_PROPAGATION_OSD_BURST, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 210_000)
        .expect("step2 valid");
    forged_desc.mean_burst_suppression_fidelity_ppm ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage311_snbp_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnbpBurstNode> = (0..6).map(|i| make_test_snbp_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_BELIEF_PROPAGATION_OSD_BURST, 1, &nodes, 430_000)
        .expect("clean latch must succeed");

    for offset in 0..SNBP_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnbpDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering SNBP wire byte offset {offset} must fail verification"
        );
    }
}
