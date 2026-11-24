#![forbid(unsafe_code)]

//! Integration Tests for Stage 289: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Sequence Verification & Leakage Compensation Engine (SNMC)
//! Conformance: CONF-271

use hyperii_crypto::nanowire_topological_braiding_verification_leakage_compensation::*;

#[test]
fn integration_stage289_snmc_verification_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmcVerificationEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_snmc_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| SnmcTelemetryEntry {
            node_id: id,
            braid_fidelity_permille: 960 + id * 3,
            leakage_suppression_db: 40 + id * 5,
            verification_margin_ppm: 50 + id * 10,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_snmc_lifecycle(
            PROFILE_BRAID_SEQUENCE_VERIFICATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_SNMC_LATENCY_NS);

    let decoded =
        SnmcDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage289_snmc_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmcVerificationEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_snmc_node(1)];
    let telemetry = vec![SnmcTelemetryEntry {
        node_id: 1,
        braid_fidelity_permille: 980,
        leakage_suppression_db: 55,
        verification_margin_ppm: 50,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_snmc_lifecycle(
        PROFILE_AUTONOMOUS_MULTI_QUBIT_BRAID_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(SnmcVerificationError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage289_snmc_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmcVerificationEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_snmc_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| SnmcTelemetryEntry {
            node_id: id,
            braid_fidelity_permille: 975,
            leakage_suppression_db: 60,
            verification_margin_ppm: 40,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_snmc_lifecycle(
            PROFILE_CLOSED_LOOP_TOPOLOGICAL_STABILIZATION,
            &calibration,
            &telemetry,
            &tx,
            &rx,
            1,
        )
        .expect("Lifecycle execution should succeed");

    let corruption_indices = [0, 3, 4, 5, 7, 8, 12, 16, 20, 24, 28, 32, 36, 40, 80, 208];

    for &idx in &corruption_indices {
        let mut corrupted_wire = wire;
        corrupted_wire[idx] ^= 0xAA;
        assert!(
            SnmcDescriptor::from_wire_bytes(&corrupted_wire, &auth_key).is_err(),
            "Corrupted byte at index {idx} must be rejected"
        );
    }
}
