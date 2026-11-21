#![forbid(unsafe_code)]
//! Integration Tests for Stage 249: Superconducting Nanowire Topological Entanglement Cluster State Graph Coloring & Blind Quantum Computation Engine (`SNCG`)
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/480
//! - Conformance: CONF-231 (IETF draft-hyperii-core-protocol-03)

use hyperii_crypto::nanowire_cluster_graph_coloring_blind_computation::{
    make_test_sncg_node, SncgBlindTelemetryEntry, SncgDescriptor, SncgGraphColoringEngine,
    SncgGraphColoringError, MAX_SNCG_LATENCY_NS,
    PROFILE_CRYOGENIC_NANOWIRE_VERIFIABLE_BLIND_COMPUTATION,
    PROFILE_FAULT_TOLERANT_TOPOLOGICAL_GRAPH_COLORING,
    PROFILE_HIGH_THRESHOLD_SURFACE_CODE_STABILIZER_FABRIC,
    PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH, SNCG_GRAPH_COLORING_MAGIC,
    SNCG_GRAPH_COLORING_WIRE_LEN,
};

#[test]
fn test_sncg_all_operational_profiles_lifecycle() {
    let profiles = [
        (PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH, 4, 256),
        (PROFILE_FAULT_TOLERANT_TOPOLOGICAL_GRAPH_COLORING, 6, 512),
        (
            PROFILE_CRYOGENIC_NANOWIRE_VERIFIABLE_BLIND_COMPUTATION,
            3,
            128,
        ),
        (
            PROFILE_HIGH_THRESHOLD_SURFACE_CODE_STABILIZER_FABRIC,
            8,
            1024,
        ),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_chromatic, exp_depth)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine = SncgGraphColoringEngine::new(epoch - 1).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=24).map(make_test_sncg_node).collect();
        let telemetry: Vec<_> = (1..=24)
            .map(|i| SncgBlindTelemetryEntry {
                node_id: i,
                blind_privacy_fidelity_permille: 970 + (i % 6) * 4,
                cluster_entanglement_witness_permille: 940 + (i % 8) * 5,
                trap_qubit_detection_efficiency_permille: 950 + (i % 5) * 8,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_sncg_lifecycle(
                profile_id, &nodes, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, SNCG_GRAPH_COLORING_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_graph_nodes_count, 24);
        assert_eq!(desc.mean_graph_coloring_chromatic_number, exp_chromatic);
        assert_eq!(desc.mean_blind_quantum_circuit_depth, exp_depth);
        assert!(desc.execution_latency_ns <= MAX_SNCG_LATENCY_NS);

        assert_eq!(wire.len(), SNCG_GRAPH_COLORING_WIRE_LEN);
        let decoded = SncgDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_sncg_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SncgGraphColoringEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=16).map(make_test_sncg_node).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| SncgBlindTelemetryEntry {
            node_id: i,
            blind_privacy_fidelity_permille: 980,
            cluster_entanglement_witness_permille: 955,
            trap_qubit_detection_efficiency_permille: 965,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_sncg_lifecycle(
            PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH,
            &nodes,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle failed");

    // 16 critical tamper offsets across header, metrics, digests, and MAC
    let tamper_offsets = [0, 3, 4, 5, 6, 7, 8, 12, 16, 20, 40, 48, 80, 112, 144, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = SncgDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_sncg_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = SncgGraphColoringEngine::new(10).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=8).map(make_test_sncg_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| SncgBlindTelemetryEntry {
            node_id: i,
            blind_privacy_fidelity_permille: 980,
            cluster_entanglement_witness_permille: 960,
            trap_qubit_detection_efficiency_permille: 970,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 10 when current is 10)
    let res = engine.execute_full_sncg_lifecycle(
        PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH,
        &nodes,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert_eq!(
        res.unwrap_err(),
        SncgGraphColoringError::NonMonotonicEpoch {
            current: 10,
            next: 10,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = SncgGraphColoringEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_sncg_lifecycle(
        PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH,
        &nodes,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        SncgGraphColoringError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = SncgGraphColoringEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_sncg_lifecycle(
        PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        SncgGraphColoringError::EmptyCalibrationEntries
    );
}
