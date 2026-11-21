#![forbid(unsafe_code)]
//! Integration tests for Stage 260: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Flow Multiplexing & Dynamic Entanglement Scheduling Fabric (`HAMX`, ADR-491, `CONF-242`)

use hyperii_hnx::space_ground_cv_anyonic_flow_multiplexing_fabric::{
    make_test_hamx_node, HamxCvFlowMultiplexingEngine, HamxDescriptor, HamxFlowCalibrationEntry,
    HamxFlowTelemetryEntry, HAMX_FLOW_MULTIPLEXING_MAGIC, HAMX_FLOW_MULTIPLEXING_WIRE_LEN,
    MAX_HAMX_LATENCY_NS, PROFILE_ATMOSPHERIC_BURST_BUFFER_ALLOCATION,
    PROFILE_DYNAMIC_ENTANGLEMENT_TRAFFIC_SCHEDULING, PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
    PROFILE_TOPOLOGICAL_QOS_BANDWIDTH_RESERVATION,
};

#[test]
fn test_integration_stage260_hamx_full_lifecycle_across_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let profiles = [
        (
            PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
            "Space-Ground Flow Multiplexing",
        ),
        (
            PROFILE_DYNAMIC_ENTANGLEMENT_TRAFFIC_SCHEDULING,
            "Dynamic Entanglement Traffic Scheduling",
        ),
        (
            PROFILE_ATMOSPHERIC_BURST_BUFFER_ALLOCATION,
            "Atmospheric Burst Buffer Allocation",
        ),
        (
            PROFILE_TOPOLOGICAL_QOS_BANDWIDTH_RESERVATION,
            "Topological QoS Bandwidth Reservation",
        ),
    ];

    let entries: Vec<HamxFlowCalibrationEntry> = (1..=16).map(make_test_hamx_node).collect();

    let telemetry: Vec<HamxFlowTelemetryEntry> = (1..=16)
        .map(|i| HamxFlowTelemetryEntry {
            node_id: i,
            multiplexed_state_fidelity_permille: 991 + (i % 9),
            scheduling_fairness_permille: 990 + (i % 8),
            propagation_delay_ns: 1500 + (i % 20),
        })
        .collect();

    for (epoch_idx, &(profile_id, label)) in profiles.iter().enumerate() {
        let mut engine =
            HamxCvFlowMultiplexingEngine::new(epoch_idx as u32).with_auth_key(auth_key);

        let (descriptor, wire_bytes) = engine
            .execute_full_hamx_lifecycle(
                profile_id,
                &entries,
                &telemetry,
                &tx_master,
                &rx_target,
                (epoch_idx as u32) + 1,
            )
            .unwrap_or_else(|_| panic!("Failed to execute HAMX lifecycle for {label}"));

        assert_eq!(wire_bytes.len(), HAMX_FLOW_MULTIPLEXING_WIRE_LEN);
        assert_eq!(descriptor.magic, HAMX_FLOW_MULTIPLEXING_MAGIC);
        assert_eq!(descriptor.profile_id, profile_id);
        assert_eq!(descriptor.epoch, (epoch_idx as u32) + 1);
        assert_eq!(descriptor.evaluated_flow_nodes_count, 16);
        assert!(descriptor.mean_multiplexed_state_fidelity_permille >= 950);
        assert!(descriptor.mean_scheduling_fairness_permille >= 950);
        assert!(descriptor.mean_atmospheric_transmissivity_permille >= 850);
        assert!(descriptor.mean_allocation_efficiency_permille >= 900);
        assert!(descriptor.mean_multiplexing_throughput_kpps >= 1200);
        assert!(descriptor.mean_qos_bandwidth_availability_permille >= 900);
        assert!(descriptor.execution_latency_ns <= MAX_HAMX_LATENCY_NS);

        let parsed = HamxDescriptor::from_wire_bytes(&wire_bytes, &auth_key)
            .unwrap_or_else(|_| panic!("Failed to parse wire bytes for {label}"));
        assert_eq!(parsed, descriptor);
    }
}

#[test]
fn test_integration_stage260_hamx_16_point_tamper_matrix() {
    let auth_key = [0x3Cu8; 32];
    let tx_master = [0x01u8; 32];
    let rx_target = [0x02u8; 32];

    let mut engine = HamxCvFlowMultiplexingEngine::new(0).with_auth_key(auth_key);
    let entries = vec![
        make_test_hamx_node(101),
        make_test_hamx_node(102),
        make_test_hamx_node(103),
    ];
    let telemetry = vec![
        HamxFlowTelemetryEntry {
            node_id: 101,
            multiplexed_state_fidelity_permille: 994,
            scheduling_fairness_permille: 991,
            propagation_delay_ns: 1520,
        },
        HamxFlowTelemetryEntry {
            node_id: 102,
            multiplexed_state_fidelity_permille: 995,
            scheduling_fairness_permille: 992,
            propagation_delay_ns: 1510,
        },
        HamxFlowTelemetryEntry {
            node_id: 103,
            multiplexed_state_fidelity_permille: 996,
            scheduling_fairness_permille: 993,
            propagation_delay_ns: 1530,
        },
    ];

    let (_desc, wire_bytes) = engine
        .execute_full_hamx_lifecycle(
            PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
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
        12,  // Evaluated flow nodes count
        16,  // Mean multiplexed state fidelity
        20,  // Mean scheduling fairness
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
            HamxDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tampered byte at offset {offset} must fail verification"
        );
    }
}

#[test]
fn test_integration_stage260_hamx_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamxCvFlowMultiplexingEngine::new(10).with_auth_key(auth_key);

    let entries = vec![make_test_hamx_node(1)];
    let telemetry = vec![HamxFlowTelemetryEntry {
        node_id: 1,
        multiplexed_state_fidelity_permille: 995,
        scheduling_fairness_permille: 991,
        propagation_delay_ns: 1515,
    }];

    // Epoch regression check (requested 10 <= current 10)
    let res = engine.execute_full_hamx_lifecycle(
        PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(res.is_err());

    // Valid forward epoch transition
    let res = engine.execute_full_hamx_lifecycle(
        PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res.is_ok());

    // Second regression check (requested 11 <= current 11)
    let res2 = engine.execute_full_hamx_lifecycle(
        PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res2.is_err());
}
