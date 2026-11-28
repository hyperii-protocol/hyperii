#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanb, make_test_hanb_node, HanbDescriptor, HanbError, HanbHandoverLinkNode,
    HanbLinkHandoverEngine, HANB_DESCRIPTOR_BYTES, MAX_HANB_LATENCY_NS,
    PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW, PROFILE_HITLESS_GROUND_SITE_DIVERSITY,
    PROFILE_OCCULTATION_RELAY_POWER_ALLOCATOR,
};

fn build_engine() -> HanbLinkHandoverEngine {
    HanbLinkHandoverEngine::new(
        blake3_hash(b"HANB-INT-MAC-KEY-V1"),
        blake3_hash(b"HANB-INT-TX-HGEI-V1"),
        blake3_hash(b"HANB-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage310_hanb_link_handover_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let links_e1: Vec<HanbHandoverLinkNode> = (0..3).map(|i| make_test_hanb_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_HITLESS_GROUND_SITE_DIVERSITY, 1, &links_e1, 365_000)
        .expect("epoch 1 handover latch must succeed");
    assert_eq!(wire1.len(), HANB_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HanbDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&links_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let links_e2: Vec<HanbHandoverLinkNode> = (0..6).map(|i| make_test_hanb_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_OCCULTATION_RELAY_POWER_ALLOCATOR,
            2,
            &links_e2,
            580_000,
        )
        .expect("epoch 2 handover latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(
        desc2.handover_merkle_root,
        derive_merkle_root_hanb(&links_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanbDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&links_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANB-WRONG-MAC-KEY");
    assert_eq!(
        HanbDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&links_e2)),
        Err(HanbError::InvalidMac)
    );
}

#[test]
fn integration_stage310_hanb_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let links_e4: Vec<HanbHandoverLinkNode> = (0..2).map(|i| make_test_hanb_node(i, 4)).collect();

    engine
        .execute_and_latch(
            PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW,
            4,
            &links_e4,
            205_000,
        )
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW,
            4,
            &links_e4,
            205_000
        ),
        Err(HanbError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW,
            3,
            &links_e4,
            205_000
        ),
        Err(HanbError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW,
            5,
            &links_e4,
            MAX_HANB_LATENCY_NS + 100,
        ),
        Err(HanbError::LatencySloExceeded { .. })
    ));

    let links_e5: Vec<HanbHandoverLinkNode> = (0..2).map(|i| make_test_hanb_node(i, 5)).collect();
    let batch = engine
        .step1_validate_links(PROFILE_HITLESS_GROUND_SITE_DIVERSITY, 5, &links_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 225_000)
        .expect("step2 valid");
    forged_desc.mean_link_budget_margin_db_x100 ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &links_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage310_hanb_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let links: Vec<HanbHandoverLinkNode> = (0..5).map(|i| make_test_hanb_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_HITLESS_GROUND_SITE_DIVERSITY, 1, &links, 445_000)
        .expect("clean latch must succeed");

    for offset in 0..HANB_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HanbDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&links));
        assert!(
            res.is_err(),
            "tampering HANB wire byte offset {offset} must fail verification"
        );
    }
}
