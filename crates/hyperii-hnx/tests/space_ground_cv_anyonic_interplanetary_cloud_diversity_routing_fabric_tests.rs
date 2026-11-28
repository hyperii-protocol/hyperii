#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hanc, make_test_hanc_node, HancCloudDiversityEngine, HancDescriptor,
    HancDiversitySiteNode, HancError, HANC_DESCRIPTOR_BYTES, MAX_HANC_LATENCY_NS,
    PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE, PROFILE_MULTI_SITE_APERTURE_DIVERSITY,
    PROFILE_ORBITAL_DTN_CUSTODY_REROUTE,
};

fn build_engine() -> HancCloudDiversityEngine {
    HancCloudDiversityEngine::new(
        blake3_hash(b"HANC-INT-MAC-KEY-V1"),
        blake3_hash(b"HANC-INT-TX-HGEI-V1"),
        blake3_hash(b"HANC-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage312_hanc_cloud_diversity_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let sites_e1: Vec<HancDiversitySiteNode> = (0..3).map(|i| make_test_hanc_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(
            PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE,
            1,
            &sites_e1,
            355_000,
        )
        .expect("epoch 1 diversity latch must succeed");
    assert_eq!(wire1.len(), HANC_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HancDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&sites_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let sites_e2: Vec<HancDiversitySiteNode> = (0..6).map(|i| make_test_hanc_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_MULTI_SITE_APERTURE_DIVERSITY, 2, &sites_e2, 560_000)
        .expect("epoch 2 diversity latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(
        desc2.diversity_merkle_root,
        derive_merkle_root_hanc(&sites_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HancDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&sites_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANC-WRONG-MAC-KEY");
    assert_eq!(
        HancDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&sites_e2)),
        Err(HancError::InvalidMac)
    );
}

#[test]
fn integration_stage312_hanc_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let sites_e4: Vec<HancDiversitySiteNode> = (0..2).map(|i| make_test_hanc_node(i, 4)).collect();

    engine
        .execute_and_latch(PROFILE_ORBITAL_DTN_CUSTODY_REROUTE, 4, &sites_e4, 215_000)
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_ORBITAL_DTN_CUSTODY_REROUTE, 4, &sites_e4, 215_000),
        Err(HancError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_ORBITAL_DTN_CUSTODY_REROUTE, 3, &sites_e4, 215_000),
        Err(HancError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_ORBITAL_DTN_CUSTODY_REROUTE,
            5,
            &sites_e4,
            MAX_HANC_LATENCY_NS + 100,
        ),
        Err(HancError::LatencySloExceeded { .. })
    ));

    let sites_e5: Vec<HancDiversitySiteNode> = (0..2).map(|i| make_test_hanc_node(i, 5)).collect();
    let batch = engine
        .step1_validate_sites(PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE, 5, &sites_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 230_000)
        .expect("step2 valid");
    forged_desc.mean_atmospheric_fade_margin_db_x100 ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &sites_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage312_hanc_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let sites: Vec<HancDiversitySiteNode> = (0..5).map(|i| make_test_hanc_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE, 1, &sites, 435_000)
        .expect("clean latch must succeed");

    for offset in 0..HANC_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HancDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&sites));
        assert!(
            res.is_err(),
            "tampering HANC wire byte offset {offset} must fail verification"
        );
    }
}
