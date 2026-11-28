#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hamy, make_test_hamy_node, HamyDescriptor, HamyEqualizerChannelNode,
    HamyError, HamyMimoEqualizationEngine, HAMY_DESCRIPTOR_BYTES, MAX_HAMY_LATENCY_NS,
    PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER, PROFILE_SPATIO_SPECTRAL_MMSE_FILTER,
    PROFILE_VOLTERRA_NONLINEAR_COMPENSATOR,
};

fn build_engine() -> HamyMimoEqualizationEngine {
    HamyMimoEqualizationEngine::new(
        blake3_hash(b"HAMY-INT-MAC-KEY-V1"),
        blake3_hash(b"HAMY-INT-TX-HGEI-V1"),
        blake3_hash(b"HAMY-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage304_hamy_mimo_equalization_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let ch_e1: Vec<HamyEqualizerChannelNode> = (0..3).map(|i| make_test_hamy_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER, 1, &ch_e1, 390_000)
        .expect("epoch 1 equalization latch must succeed");
    assert_eq!(wire1.len(), HAMY_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HamyDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&ch_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let ch_e2: Vec<HamyEqualizerChannelNode> = (0..6).map(|i| make_test_hamy_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_VOLTERRA_NONLINEAR_COMPENSATOR, 2, &ch_e2, 620_000)
        .expect("epoch 2 equalization latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.equalizer_merkle_root, derive_merkle_root_hamy(&ch_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HamyDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&ch_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HAMY-WRONG-MAC-KEY");
    assert_eq!(
        HamyDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&ch_e2)),
        Err(HamyError::InvalidMac)
    );
}

#[test]
fn integration_stage304_hamy_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let ch_e4: Vec<HamyEqualizerChannelNode> = (0..2).map(|i| make_test_hamy_node(i, 4)).collect();

    engine
        .execute_and_latch(PROFILE_SPATIO_SPECTRAL_MMSE_FILTER, 4, &ch_e4, 210_000)
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_SPATIO_SPECTRAL_MMSE_FILTER, 4, &ch_e4, 210_000),
        Err(HamyError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_SPATIO_SPECTRAL_MMSE_FILTER, 3, &ch_e4, 210_000),
        Err(HamyError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_SPATIO_SPECTRAL_MMSE_FILTER,
            5,
            &ch_e4,
            MAX_HAMY_LATENCY_NS + 100,
        ),
        Err(HamyError::LatencySloExceeded { .. })
    ));

    let ch_e5: Vec<HamyEqualizerChannelNode> = (0..2).map(|i| make_test_hamy_node(i, 5)).collect();
    let batch = engine
        .step1_validate_channels(PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER, 5, &ch_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 250_000)
        .expect("step2 valid");
    forged_desc.mean_oam_channel_purity_ppm ^= 0x02;
    assert!(engine.step3_verify_and_latch(&forged_desc, &ch_e5).is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage304_hamy_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let channels: Vec<HamyEqualizerChannelNode> =
        (0..5).map(|i| make_test_hamy_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER, 1, &channels, 475_000)
        .expect("clean latch must succeed");

    for offset in 0..HAMY_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res =
            HamyDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&channels));
        assert!(
            res.is_err(),
            "tampering HAMY wire byte offset {offset} must fail verification"
        );
    }
}
