#![forbid(unsafe_code)]
//! Integration Tests for Stage 254: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Teleportation Routing & Quantum Repeater Mesh Fabric (`HAAR`)
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/397/485
//! - Conformance: CONF-236 (IETF draft-hyperii-core-protocol-03)

use hyperii_hnx::space_ground_cv_anyonic_routing_fabric::{
    make_test_haar_node, HaarCvAnyonicRoutingEngine, HaarCvAnyonicRoutingError, HaarDescriptor,
    HaarRoutingTelemetryEntry, HAAR_ANYONIC_ROUTING_MAGIC, HAAR_ANYONIC_ROUTING_WIRE_LEN,
    MAX_HAAR_LATENCY_NS, PROFILE_MULTI_HOP_CONSTELLATION_ANYONIC_MESH_ROUTING,
    PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING,
    PROFILE_TURBULENCE_ADAPTIVE_TOPOLOGICAL_REROUTING,
    PROFILE_ULTRA_LOW_LATENCY_ANYONIC_QUANTUM_TELEPORTATION_BACKBONE,
};

#[test]
fn test_haar_all_operational_profiles_lifecycle() {
    let profiles = [
        (
            PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING,
            1800,
            988,
        ),
        (
            PROFILE_MULTI_HOP_CONSTELLATION_ANYONIC_MESH_ROUTING,
            3200,
            992,
        ),
        (PROFILE_TURBULENCE_ADAPTIVE_TOPOLOGICAL_REROUTING, 2400, 985),
        (
            PROFILE_ULTRA_LOW_LATENCY_ANYONIC_QUANTUM_TELEPORTATION_BACKBONE,
            4800,
            997,
        ),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_throughput, exp_availability)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine = HaarCvAnyonicRoutingEngine::new(epoch - 1).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=20).map(make_test_haar_node).collect();
        let telemetry: Vec<_> = (1..=20)
            .map(|i| HaarRoutingTelemetryEntry {
                node_id: i,
                teleported_state_fidelity_permille: 960 + (i % 8) * 4,
                anyonic_routing_overhead_ns: 70 + (i % 10) * 8,
                topological_packet_loss_permille: 4 + (i % 6) * 2,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_haar_lifecycle(
                profile_id, &nodes, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, HAAR_ANYONIC_ROUTING_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_routing_nodes_count, 20);
        assert_eq!(
            desc.mean_topological_routing_throughput_kpps,
            exp_throughput
        );
        assert_eq!(desc.mean_mesh_availability_permille, exp_availability);
        assert!(desc.execution_latency_ns <= MAX_HAAR_LATENCY_NS);

        assert_eq!(wire.len(), HAAR_ANYONIC_ROUTING_WIRE_LEN);
        let decoded = HaarDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_haar_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HaarCvAnyonicRoutingEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=16).map(make_test_haar_node).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| HaarRoutingTelemetryEntry {
            node_id: i,
            teleported_state_fidelity_permille: 975,
            anyonic_routing_overhead_ns: 90,
            topological_packet_loss_permille: 6,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_haar_lifecycle(
            PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING,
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
        let res = HaarDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_haar_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = HaarCvAnyonicRoutingEngine::new(5).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=8).map(make_test_haar_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| HaarRoutingTelemetryEntry {
            node_id: i,
            teleported_state_fidelity_permille: 970,
            anyonic_routing_overhead_ns: 85,
            topological_packet_loss_permille: 5,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 5 when current is 5)
    let res = engine.execute_full_haar_lifecycle(
        PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING,
        &nodes,
        &telemetry,
        &tx_master,
        &rx_target,
        5,
    );
    assert_eq!(
        res.unwrap_err(),
        HaarCvAnyonicRoutingError::NonMonotonicEpoch {
            current: 5,
            next: 5,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = HaarCvAnyonicRoutingEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_haar_lifecycle(
        PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING,
        &nodes,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        HaarCvAnyonicRoutingError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = HaarCvAnyonicRoutingEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_haar_lifecycle(
        PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        HaarCvAnyonicRoutingError::EmptyCalibrationEntries
    );
}
