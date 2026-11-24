#![forbid(unsafe_code)]

//! Integration Tests for Stage 283: Cryogenic Superconducting Nanowire Topological Anyonic Fault-Tolerant Magic State Distillation & Multi-Qubit Transversal Logical Clifford Synthesis Engine (SNMS)
//! Conformance: CONF-265

use hyperii_crypto::nanowire_topological_magic_state_distillation::*;

#[test]
fn integration_stage283_snms_distillation_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmsDistillationEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_snms_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| SnmsDistillationTelemetryEntry {
            node_id: id,
            output_fidelity_permille: 960 + id * 3,
            yield_rate_permille: 700 + id * 20,
            distilled_state_count: 500 + id * 50,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_snms_lifecycle(
            PROFILE_FIFTEEN_TO_ONE_MAGIC_STATE_DISTILLATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_factories_count, 8);
    assert!(desc.execution_latency_ns <= MAX_SNMS_LATENCY_NS);

    let decoded =
        SnmsDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage283_snms_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmsDistillationEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_snms_node(1)];
    let telemetry = vec![SnmsDistillationTelemetryEntry {
        node_id: 1,
        output_fidelity_permille: 980,
        yield_rate_permille: 750,
        distilled_state_count: 500,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_snms_lifecycle(
        PROFILE_FAULT_TOLERANT_DISTILLATION_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(SnmsDistillationError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage283_snms_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmsDistillationEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_snms_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| SnmsDistillationTelemetryEntry {
            node_id: id,
            output_fidelity_permille: 975,
            yield_rate_permille: 800,
            distilled_state_count: 600,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_snms_lifecycle(
            PROFILE_TRANSVERSAL_CLIFFORD_GATE_SYNTHESIS,
            &calibration,
            &telemetry,
            &tx,
            &rx,
            1,
        )
        .expect("Baseline execution should succeed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 210];
    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        assert!(
            SnmsDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
            "Tamper at byte offset {offset} must trigger rejection"
        );
    }
}
