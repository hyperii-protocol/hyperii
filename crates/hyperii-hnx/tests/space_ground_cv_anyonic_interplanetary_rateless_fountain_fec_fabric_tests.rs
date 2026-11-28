#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hamm, make_test_hamm_node, HammDescriptor, HammError, HammFountainBlockNode,
    HammFountainFecEngine, HAMM_DESCRIPTOR_BYTES, MAX_HAMM_LATENCY_NS,
    PROFILE_ERASURE_DEEP_SPACE_RECOVERY, PROFILE_LT_FOUNTAIN_HYBRID_ARQ,
    PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC,
};

fn build_engine() -> HammFountainFecEngine {
    HammFountainFecEngine::new(
        blake3_hash(b"HAMM-INT-MAC-KEY-V1"),
        blake3_hash(b"HAMM-INT-TX-HGEI-V1"),
        blake3_hash(b"HAMM-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage306_hamm_fountain_fec_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let blk_e1: Vec<HammFountainBlockNode> = (0..3).map(|i| make_test_hamm_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC, 1, &blk_e1, 380_000)
        .expect("epoch 1 FEC latch must succeed");
    assert_eq!(wire1.len(), HAMM_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HammDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&blk_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let blk_e2: Vec<HammFountainBlockNode> = (0..6).map(|i| make_test_hamm_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_LT_FOUNTAIN_HYBRID_ARQ, 2, &blk_e2, 610_000)
        .expect("epoch 2 FEC latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.fountain_merkle_root, derive_merkle_root_hamm(&blk_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HammDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&blk_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HAMM-WRONG-MAC-KEY");
    assert_eq!(
        HammDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&blk_e2)),
        Err(HammError::InvalidMac)
    );
}

#[test]
fn integration_stage306_hamm_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let blk_e4: Vec<HammFountainBlockNode> = (0..2).map(|i| make_test_hamm_node(i, 4)).collect();

    engine
        .execute_and_latch(PROFILE_ERASURE_DEEP_SPACE_RECOVERY, 4, &blk_e4, 215_000)
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_ERASURE_DEEP_SPACE_RECOVERY, 4, &blk_e4, 215_000),
        Err(HammError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_ERASURE_DEEP_SPACE_RECOVERY, 3, &blk_e4, 215_000),
        Err(HammError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ERASURE_DEEP_SPACE_RECOVERY,
            5,
            &blk_e4,
            MAX_HAMM_LATENCY_NS + 100,
        ),
        Err(HammError::LatencySloExceeded { .. })
    ));

    let blk_e5: Vec<HammFountainBlockNode> = (0..2).map(|i| make_test_hamm_node(i, 5)).collect();
    let batch = engine
        .step1_validate_blocks(PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC, 5, &blk_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 240_000)
        .expect("step2 valid");
    forged_desc.mean_erasure_recovery_rate_ppm ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &blk_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage306_hamm_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let blocks: Vec<HammFountainBlockNode> = (0..5).map(|i| make_test_hamm_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC, 1, &blocks, 460_000)
        .expect("clean latch must succeed");

    for offset in 0..HAMM_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res =
            HammDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&blocks));
        assert!(
            res.is_err(),
            "tampering HAMM wire byte offset {offset} must fail verification"
        );
    }
}
