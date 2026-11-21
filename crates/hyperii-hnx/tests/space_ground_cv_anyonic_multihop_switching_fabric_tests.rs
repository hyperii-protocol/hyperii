#![forbid(unsafe_code)]
//! Integration tests for Stage 258: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Routing Switching & Mesh Memory Routing Fabric (`HAMS`, ADR-489, `CONF-240`)

use hyperii_hnx::space_ground_cv_anyonic_multihop_switching_fabric::{
    make_test_hams_node, HamsCvMultiHopSwitchingEngine, HamsDescriptor, HamsSwitchCalibrationEntry,
    HamsSwitchTelemetryEntry, HAMS_MULTI_HOP_SWITCHING_MAGIC, HAMS_MULTI_HOP_SWITCHING_WIRE_LEN,
    MAX_HAMS_LATENCY_NS, PROFILE_DYNAMIC_ATMOSPHERIC_ROUTE_RECONFIGURATION,
    PROFILE_HETEROGENEOUS_CV_MEMORY_MESH_ROUTING,
    PROFILE_ORBITAL_CONSTELLATION_ANYONIC_CROSS_CONNECT,
    PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
};

#[test]
fn test_integration_stage258_hams_full_lifecycle_across_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let profiles = [
        (
            PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
            "Space-Ground Multi-Hop Switching",
        ),
        (
            PROFILE_ORBITAL_CONSTELLATION_ANYONIC_CROSS_CONNECT,
            "Orbital Constellation Cross-Connect",
        ),
        (
            PROFILE_DYNAMIC_ATMOSPHERIC_ROUTE_RECONFIGURATION,
            "Dynamic Atmospheric Route Reconfiguration",
        ),
        (
            PROFILE_HETEROGENEOUS_CV_MEMORY_MESH_ROUTING,
            "Heterogeneous CV Memory Mesh Routing",
        ),
    ];

    let entries: Vec<HamsSwitchCalibrationEntry> = (1..=16).map(make_test_hams_node).collect();

    let telemetry: Vec<HamsSwitchTelemetryEntry> = (1..=16)
        .map(|i| HamsSwitchTelemetryEntry {
            node_id: i,
            switched_state_fidelity_permille: 991 + (i % 9),
            cross_connect_isolation_permille: 990 + (i % 8),
            multi_hop_propagation_delay_ns: 20 + (i % 10),
        })
        .collect();

    for (epoch_idx, &(profile_id, label)) in profiles.iter().enumerate() {
        let mut engine =
            HamsCvMultiHopSwitchingEngine::new(epoch_idx as u32).with_auth_key(auth_key);

        let (descriptor, wire_bytes) = engine
            .execute_full_hams_lifecycle(
                profile_id,
                &entries,
                &telemetry,
                &tx_master,
                &rx_target,
                (epoch_idx as u32) + 1,
            )
            .unwrap_or_else(|_| panic!("Failed to execute HAMS lifecycle for {label}"));

        assert_eq!(wire_bytes.len(), HAMS_MULTI_HOP_SWITCHING_WIRE_LEN);
        assert_eq!(descriptor.magic, HAMS_MULTI_HOP_SWITCHING_MAGIC);
        assert_eq!(descriptor.profile_id, profile_id);
        assert_eq!(descriptor.epoch, (epoch_idx as u32) + 1);
        assert_eq!(descriptor.evaluated_switch_nodes_count, 16);
        assert!(descriptor.mean_switched_state_fidelity_permille >= 950);
        assert!(descriptor.mean_cross_connect_isolation_permille >= 950);
        assert!(descriptor.mean_channel_transmissivity_permille >= 950);
        assert!(descriptor.mean_switching_efficiency_permille >= 950);
        assert!(descriptor.mean_switching_throughput_kpps >= 2000);
        assert!(descriptor.mean_mesh_route_availability_permille >= 980);
        assert!(descriptor.execution_latency_ns <= MAX_HAMS_LATENCY_NS);

        let parsed = HamsDescriptor::from_wire_bytes(&wire_bytes, &auth_key)
            .unwrap_or_else(|_| panic!("Failed to parse wire bytes for {label}"));
        assert_eq!(parsed, descriptor);
    }
}

#[test]
fn test_integration_stage258_hams_16_point_tamper_matrix() {
    let auth_key = [0x3Cu8; 32];
    let tx_master = [0x01u8; 32];
    let rx_target = [0x02u8; 32];

    let mut engine = HamsCvMultiHopSwitchingEngine::new(0).with_auth_key(auth_key);
    let entries = vec![
        make_test_hams_node(101),
        make_test_hams_node(102),
        make_test_hams_node(103),
    ];
    let telemetry = vec![
        HamsSwitchTelemetryEntry {
            node_id: 101,
            switched_state_fidelity_permille: 994,
            cross_connect_isolation_permille: 991,
            multi_hop_propagation_delay_ns: 25,
        },
        HamsSwitchTelemetryEntry {
            node_id: 102,
            switched_state_fidelity_permille: 995,
            cross_connect_isolation_permille: 992,
            multi_hop_propagation_delay_ns: 26,
        },
        HamsSwitchTelemetryEntry {
            node_id: 103,
            switched_state_fidelity_permille: 996,
            cross_connect_isolation_permille: 993,
            multi_hop_propagation_delay_ns: 27,
        },
    ];

    let (_desc, wire_bytes) = engine
        .execute_full_hams_lifecycle(
            PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
            &entries,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Execution failed");

    // 16 critical tamper points
    let tamper_offsets = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        2,   // Magic byte 2
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile low byte
        8,   // Epoch low byte
        12,  // Evaluated switch nodes count
        16,  // Mean switched state fidelity
        20,  // Mean cross connect isolation
        40,  // Latency
        48,  // Master HGEI start
        80,  // Target HGEI start
        112, // Merkle root start
        208, // Keyed BLAKE3 MAC start
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire_bytes;
        tampered[offset] ^= 0xAA;
        assert!(
            HamsDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tampered byte at offset {offset} must fail verification"
        );
    }
}

#[test]
fn test_integration_stage258_hams_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamsCvMultiHopSwitchingEngine::new(10).with_auth_key(auth_key);

    let entries = vec![make_test_hams_node(1)];
    let telemetry = vec![HamsSwitchTelemetryEntry {
        node_id: 1,
        switched_state_fidelity_permille: 995,
        cross_connect_isolation_permille: 991,
        multi_hop_propagation_delay_ns: 22,
    }];

    // Epoch regression check (requested 10 <= current 10)
    let res = engine.execute_full_hams_lifecycle(
        PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(res.is_err());

    // Valid forward epoch transition
    let res = engine.execute_full_hams_lifecycle(
        PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res.is_ok());

    // Second regression check (requested 11 <= current 11)
    let res2 = engine.execute_full_hams_lifecycle(
        PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res2.is_err());
}
