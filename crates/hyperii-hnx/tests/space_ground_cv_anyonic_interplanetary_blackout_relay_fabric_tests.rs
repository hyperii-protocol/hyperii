#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hand, make_test_hand_node, HandBlackoutRelayEngine, HandBlackoutRelayNode,
    HandDescriptor, HandError, HAND_DESCRIPTOR_BYTES, MAX_HAND_LATENCY_NS,
    PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING, PROFILE_SHAPIRO_GRAVITATIONAL_DELAY_LOCK,
    PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR,
};

fn build_engine() -> HandBlackoutRelayEngine {
    HandBlackoutRelayEngine::new(
        blake3_hash(b"HAND-INT-MAC-KEY-V1"),
        blake3_hash(b"HAND-INT-TX-HGEI-V1"),
        blake3_hash(b"HAND-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage314_hand_blackout_relay_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let hops_e1: Vec<HandBlackoutRelayNode> = (0..3).map(|i| make_test_hand_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR, 1, &hops_e1, 350_000)
        .expect("epoch 1 HAND latch must succeed");
    assert_eq!(wire1.len(), HAND_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HandDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&hops_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let hops_e2: Vec<HandBlackoutRelayNode> = (0..6).map(|i| make_test_hand_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_SHAPIRO_GRAVITATIONAL_DELAY_LOCK,
            2,
            &hops_e2,
            540_000,
        )
        .expect("epoch 2 HAND latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.relay_merkle_root, derive_merkle_root_hand(&hops_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HandDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&hops_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HAND-WRONG-MAC-KEY");
    assert_eq!(
        HandDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&hops_e2)),
        Err(HandError::InvalidMac)
    );
}

#[test]
fn integration_stage314_hand_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let hops_e4: Vec<HandBlackoutRelayNode> = (0..2).map(|i| make_test_hand_node(i, 4)).collect();

    engine
        .execute_and_latch(PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING, 4, &hops_e4, 210_000)
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING, 4, &hops_e4, 210_000),
        Err(HandError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING, 3, &hops_e4, 210_000),
        Err(HandError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_DTN_BUNDLE_BACKPRESSURE_PACING,
            5,
            &hops_e4,
            MAX_HAND_LATENCY_NS + 100,
        ),
        Err(HandError::LatencySloExceeded { .. })
    ));

    let hops_e5: Vec<HandBlackoutRelayNode> = (0..2).map(|i| make_test_hand_node(i, 5)).collect();
    let batch = engine
        .step1_validate_hops(PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR, 5, &hops_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 220_000)
        .expect("step2 valid");
    forged_desc.mean_solar_elongation_bypass_fidelity_ppm ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &hops_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage314_hand_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let hops: Vec<HandBlackoutRelayNode> = (0..5).map(|i| make_test_hand_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_SOLAR_CONJUNCTION_L4_L5_DETOUR, 1, &hops, 430_000)
        .expect("clean latch must succeed");

    for offset in 0..HAND_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HandDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&hops));
        assert!(
            res.is_err(),
            "tampering HAND wire byte offset {offset} must fail verification"
        );
    }
}
