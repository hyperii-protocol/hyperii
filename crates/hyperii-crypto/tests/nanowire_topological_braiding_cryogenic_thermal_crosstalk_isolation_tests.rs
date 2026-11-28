#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snmy, make_test_snmy_node, SnmyDescriptor, SnmyError,
    SnmyThermalIsolationEngine, SnmyThermalIsolationNode, MAX_SNMY_LATENCY_NS,
    PROFILE_DILUTION_CHAMBER_PID_LOCK, PROFILE_MILLIKELVIN_ENTHALPY_BALANCER,
    PROFILE_SHIELD_THERMAL_CROSSTALK_GUARD, SNMY_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnmyThermalIsolationEngine {
    SnmyThermalIsolationEngine::new(
        blake3_hash(b"SNMY-INT-MAC-KEY-V1"),
        blake3_hash(b"SNMY-INT-TX-HGEI-V1"),
        blake3_hash(b"SNMY-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage305_snmy_thermal_isolation_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnmyThermalIsolationNode> =
        (0..4).map(|i| make_test_snmy_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_DILUTION_CHAMBER_PID_LOCK, 1, &nodes_e1, 330_000)
        .expect("epoch 1 thermal latch must succeed");
    assert_eq!(wire1.len(), SNMY_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnmyDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<SnmyThermalIsolationNode> =
        (0..7).map(|i| make_test_snmy_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_SHIELD_THERMAL_CROSSTALK_GUARD,
            2,
            &nodes_e2,
            515_000,
        )
        .expect("epoch 2 thermal latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(
        desc2.thermal_merkle_root,
        derive_merkle_root_snmy(&nodes_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnmyDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNMY-WRONG-MAC-KEY");
    assert_eq!(
        SnmyDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(SnmyError::InvalidMac)
    );
}

#[test]
fn integration_stage305_snmy_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<SnmyThermalIsolationNode> =
        (0..3).map(|i| make_test_snmy_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_MILLIKELVIN_ENTHALPY_BALANCER, 5, &nodes_e5, 195_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_MILLIKELVIN_ENTHALPY_BALANCER, 5, &nodes_e5, 195_000),
        Err(SnmyError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_MILLIKELVIN_ENTHALPY_BALANCER, 4, &nodes_e5, 195_000),
        Err(SnmyError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_MILLIKELVIN_ENTHALPY_BALANCER,
            6,
            &nodes_e5,
            MAX_SNMY_LATENCY_NS + 10,
        ),
        Err(SnmyError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<SnmyThermalIsolationNode> =
        (0..3).map(|i| make_test_snmy_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_DILUTION_CHAMBER_PID_LOCK, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 220_000)
        .expect("step2 valid");
    forged_desc.mean_mixing_chamber_temp_uk ^= 0x04;
    assert!(engine
        .step3_verify_and_latch(&forged_desc, &nodes_e6)
        .is_err());

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage305_snmy_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnmyThermalIsolationNode> = (0..6).map(|i| make_test_snmy_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_DILUTION_CHAMBER_PID_LOCK, 1, &nodes, 470_000)
        .expect("clean latch must succeed");

    for offset in 0..SNMY_DESCRIPTOR_BYTES {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = SnmyDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "tampering SNMY wire byte offset {offset} must fail verification"
        );
    }
}
