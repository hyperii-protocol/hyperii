#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hana, make_test_hana_node, HanaClockDiscipliningEngine, HanaClockNode,
    HanaDescriptor, HanaError, HANA_DESCRIPTOR_BYTES, MAX_HANA_LATENCY_NS,
    PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK, PROFILE_RELATIVISTIC_REDSHIFT_COMPENSATOR,
    PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
};

fn build_engine() -> HanaClockDiscipliningEngine {
    HanaClockDiscipliningEngine::new(
        blake3_hash(b"HANA-INT-MAC-KEY-V1"),
        blake3_hash(b"HANA-INT-TX-HGEI-V1"),
        blake3_hash(b"HANA-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage308_hana_clock_disciplining_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let clk_e1: Vec<HanaClockNode> = (0..3).map(|i| make_test_hana_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK, 1, &clk_e1, 375_000)
        .expect("epoch 1 clock latch must succeed");
    assert_eq!(wire1.len(), HANA_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);
    assert_eq!(
        HanaDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&clk_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let clk_e2: Vec<HanaClockNode> = (0..6).map(|i| make_test_hana_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_RELATIVISTIC_REDSHIFT_COMPENSATOR,
            2,
            &clk_e2,
            595_000,
        )
        .expect("epoch 2 clock latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(desc2.clock_merkle_root, derive_merkle_root_hana(&clk_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        HanaDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&clk_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"HANA-WRONG-MAC-KEY");
    assert_eq!(
        HanaDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&clk_e2)),
        Err(HanaError::InvalidMac)
    );
}

#[test]
fn integration_stage308_hana_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let clk_e4: Vec<HanaClockNode> = (0..2).map(|i| make_test_hana_node(i, 4)).collect();

    engine
        .execute_and_latch(
            PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
            4,
            &clk_e4,
            210_000,
        )
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(
            PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
            4,
            &clk_e4,
            210_000
        ),
        Err(HanaError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        })
    );
    assert_eq!(
        engine.execute_and_latch(
            PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
            3,
            &clk_e4,
            210_000
        ),
        Err(HanaError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_TWO_WAY_OPTICAL_EPOCH_DISCIPLINE,
            5,
            &clk_e4,
            MAX_HANA_LATENCY_NS + 100,
        ),
        Err(HanaError::LatencySloExceeded { .. })
    ));

    let clk_e5: Vec<HanaClockNode> = (0..2).map(|i| make_test_hana_node(i, 5)).collect();
    let batch = engine
        .step1_validate_clocks(PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK, 5, &clk_e5)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 235_000)
        .expect("step2 valid");
    forged_desc.mean_allan_deviation_floor_e18 ^= 0x02;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &clk_e5)
        .is_err());

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage308_hana_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let clocks: Vec<HanaClockNode> = (0..5).map(|i| make_test_hana_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_OPTICAL_LATTICE_FLYWHEEL_LOCK, 1, &clocks, 455_000)
        .expect("clean latch must succeed");

    for offset in 0..HANA_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res =
            HanaDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&clocks));
        assert!(
            res.is_err(),
            "tampering HANA wire byte offset {offset} must fail verification"
        );
    }
}
