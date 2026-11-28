#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanf, make_test_hanf_node, HanfDescriptor, HanfError,
    HanfPolarizationQkdEngine, HanfPolarizationQkdNode, HANF_DESCRIPTOR_BYTES, MAX_HANF_LATENCY_NS,
    PROFILE_DECOY_STATE_QBER_DISTILLATION, PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK,
    PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH,
};

fn build_engine() -> HanfPolarizationQkdEngine {
    HanfPolarizationQkdEngine::new(
        blake3_hash(b"HANF-INT-MAC-KEY-V1"),
        blake3_hash(b"HANF-INT-TX-HGEI-V1"),
        blake3_hash(b"HANF-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage318_hanf_polarization_qkd_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let links_e1: Vec<HanfPolarizationQkdNode> =
        (0..3).map(|i| make_test_hanf_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK,
            1,
            &links_e1,
            340_000,
        )
        .expect("epoch 1 HANF latch must succeed");
    assert_eq!(wire1.len(), HANF_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HanfDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&links_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let links_e2: Vec<HanfPolarizationQkdNode> =
        (0..6).map(|i| make_test_hanf_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_DECOY_STATE_QBER_DISTILLATION, 2, &links_e2, 525_000)
        .expect("epoch 2 HANF latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.qkd_merkle_root, derive_merkle_root_hanf(&links_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanfDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&links_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANF-WRONG-MAC-KEY");
    assert_eq!(
        HanfDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&links_e2)),
        Err(HanfError::InvalidMac)
    );
}

#[test]
fn integration_stage318_hanf_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let links_e4: Vec<HanfPolarizationQkdNode> =
        (0..2).map(|i| make_test_hanf_node(i, 4)).collect();

    engine
        .execute_and_latch(PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH, 4, &links_e4, 200_000)
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH, 4, &links_e4, 200_000,),
        Err(HanfError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH, 3, &links_e4, 200_000,),
        Err(HanfError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_PQ_HYBRID_QKD_KEY_RELAY_MESH,
            5,
            &links_e4,
            MAX_HANF_LATENCY_NS + 100,
        ),
        Err(HanfError::LatencySloExceeded { .. })
    ));

    let links_e5: Vec<HanfPolarizationQkdNode> =
        (0..2).map(|i| make_test_hanf_node(i, 5)).collect();
    let batch = engine
        .step1_validate_links(PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK, 5, &links_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 210_000)
        .expect("step2 valid");
    forged_desc.mean_polarization_basis_stability_ppm ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &links_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage318_hanf_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let links: Vec<HanfPolarizationQkdNode> = (0..5).map(|i| make_test_hanf_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(
            PROFILE_HELIOCENTRIC_POLARIZATION_BASIS_LOCK,
            1,
            &links,
            420_000,
        )
        .expect("clean latch must succeed");

    for offset in 0..HANF_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HanfDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&links));
        assert!(
            res.is_err(),
            "tampering HANF wire byte offset {offset} must fail verification"
        );
    }
}
