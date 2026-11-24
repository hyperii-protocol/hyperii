#![forbid(unsafe_code)]

//! Integration Tests for Stage 291: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Network Routing & Quantum State Dissemination Engine (SNMD)
//! Conformance: CONF-273

use hyperii_crypto::nanowire_topological_braiding_network_routing_dissemination::*;

#[test]
fn integration_stage291_snmd_routing_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmdRoutingEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_snmd_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| SnmdDisseminationTelemetryEntry {
            node_id: id,
            routing_fidelity_permille: 960 + id * 3,
            dissemination_throughput_qps: 10_000 + id * 5_000,
            coherence_margin_ppm: 50 + id * 10,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_snmd_lifecycle(
            PROFILE_BRAID_NETWORK_ROUTING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_SNMD_LATENCY_NS);

    let decoded =
        SnmdDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage291_snmd_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmdRoutingEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_snmd_node(1)];
    let telemetry = vec![SnmdDisseminationTelemetryEntry {
        node_id: 1,
        routing_fidelity_permille: 980,
        dissemination_throughput_qps: 55_000,
        coherence_margin_ppm: 50,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_snmd_lifecycle(
        PROFILE_AUTONOMOUS_TOPOLOGICAL_ROUTER,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(SnmdRoutingError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage291_snmd_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmdRoutingEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_snmd_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| SnmdDisseminationTelemetryEntry {
            node_id: id,
            routing_fidelity_permille: 975,
            dissemination_throughput_qps: 60_000,
            coherence_margin_ppm: 40,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_snmd_lifecycle(
            PROFILE_MULTI_QUBIT_BRAID_FORWARDING,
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
            SnmdDescriptor::from_wire_bytes(&corrupted_wire, &auth_key).is_err(),
            "Corrupted byte at index {idx} must be rejected"
        );
    }
}
