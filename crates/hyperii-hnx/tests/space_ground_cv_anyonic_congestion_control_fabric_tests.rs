#![forbid(unsafe_code)]
//! Integration tests for Stage 262: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Congestion Control & Adaptive Rate Backpressure Fabric (`HAMC`, ADR-493, `CONF-244`)

use hyperii_hnx::space_ground_cv_anyonic_congestion_control_fabric::{
    make_test_hamc_node, HamcCongestionCalibrationEntry, HamcCongestionTelemetryEntry,
    HamcDescriptor, HamxCvCongestionControlEngine, HAMC_CONGESTION_CONTROL_MAGIC,
    HAMC_CONGESTION_CONTROL_WIRE_LEN, MAX_HAMC_LATENCY_NS,
    PROFILE_ATMOSPHERIC_FADING_BUFFER_STABILIZATION, PROFILE_DYNAMIC_RATE_BACKPRESSURE_SCHEDULING,
    PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE, PROFILE_TOPOLOGICAL_FLOW_CREDIT_RATE_CONTROL,
};

#[test]
fn test_integration_stage262_hamc_full_lifecycle_across_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let profiles = [
        (
            PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
            "Space-Ground Congestion Avoidance",
        ),
        (
            PROFILE_DYNAMIC_RATE_BACKPRESSURE_SCHEDULING,
            "Dynamic Rate Backpressure Scheduling",
        ),
        (
            PROFILE_ATMOSPHERIC_FADING_BUFFER_STABILIZATION,
            "Atmospheric Fading Buffer Stabilization",
        ),
        (
            PROFILE_TOPOLOGICAL_FLOW_CREDIT_RATE_CONTROL,
            "Topological Flow Credit Rate Control",
        ),
    ];

    let entries: Vec<HamcCongestionCalibrationEntry> = (1..=16).map(make_test_hamc_node).collect();

    let telemetry: Vec<HamcCongestionTelemetryEntry> = (1..=16)
        .map(|i| HamcCongestionTelemetryEntry {
            node_id: i,
            congested_channel_fidelity_permille: 991 + (i % 9),
            rate_adaptation_efficiency_permille: 990 + (i % 8),
            propagation_delay_ns: 1500 + (i % 20),
        })
        .collect();

    for (epoch_idx, &(profile_id, label)) in profiles.iter().enumerate() {
        let mut engine =
            HamxCvCongestionControlEngine::new(epoch_idx as u32).with_auth_key(auth_key);

        let (descriptor, wire_bytes) = engine
            .execute_full_hamc_lifecycle(
                profile_id,
                &entries,
                &telemetry,
                &tx_master,
                &rx_target,
                (epoch_idx as u32) + 1,
            )
            .unwrap_or_else(|_| panic!("Failed to execute HAMC lifecycle for {label}"));

        assert_eq!(wire_bytes.len(), HAMC_CONGESTION_CONTROL_WIRE_LEN);
        assert_eq!(descriptor.magic, HAMC_CONGESTION_CONTROL_MAGIC);
        assert_eq!(descriptor.profile_id, profile_id);
        assert_eq!(descriptor.epoch, (epoch_idx as u32) + 1);
        assert_eq!(descriptor.evaluated_congestion_nodes_count, 16);
        assert!(descriptor.mean_congested_channel_fidelity_permille >= 950);
        assert!(descriptor.mean_rate_adaptation_efficiency_permille >= 950);
        assert!(descriptor.mean_atmospheric_buffer_headroom_permille >= 850);
        assert!(descriptor.mean_backpressure_recovery_speed_permille >= 900);
        assert!(descriptor.mean_stabilized_throughput_kpps >= 1200);
        assert!(descriptor.mean_flow_credit_utilization_permille >= 900);
        assert!(descriptor.execution_latency_ns <= MAX_HAMC_LATENCY_NS);

        let parsed = HamcDescriptor::from_wire_bytes(&wire_bytes, &auth_key)
            .unwrap_or_else(|_| panic!("Failed to parse wire bytes for {label}"));
        assert_eq!(parsed, descriptor);
    }
}

#[test]
fn test_integration_stage262_hamc_16_point_tamper_matrix() {
    let auth_key = [0x3Cu8; 32];
    let tx_master = [0x01u8; 32];
    let rx_target = [0x02u8; 32];

    let mut engine = HamxCvCongestionControlEngine::new(0).with_auth_key(auth_key);
    let entries = vec![
        make_test_hamc_node(101),
        make_test_hamc_node(102),
        make_test_hamc_node(103),
    ];
    let telemetry = vec![
        HamcCongestionTelemetryEntry {
            node_id: 101,
            congested_channel_fidelity_permille: 994,
            rate_adaptation_efficiency_permille: 991,
            propagation_delay_ns: 1520,
        },
        HamcCongestionTelemetryEntry {
            node_id: 102,
            congested_channel_fidelity_permille: 995,
            rate_adaptation_efficiency_permille: 992,
            propagation_delay_ns: 1510,
        },
        HamcCongestionTelemetryEntry {
            node_id: 103,
            congested_channel_fidelity_permille: 996,
            rate_adaptation_efficiency_permille: 993,
            propagation_delay_ns: 1530,
        },
    ];

    let (_desc, wire_bytes) = engine
        .execute_full_hamc_lifecycle(
            PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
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
        12,  // Evaluated congestion nodes count
        16,  // Mean congested channel fidelity
        20,  // Mean rate adaptation efficiency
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
            HamcDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tampered byte at offset {offset} must fail verification"
        );
    }
}

#[test]
fn test_integration_stage262_hamc_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamxCvCongestionControlEngine::new(10).with_auth_key(auth_key);

    let entries = vec![make_test_hamc_node(1)];
    let telemetry = vec![HamcCongestionTelemetryEntry {
        node_id: 1,
        congested_channel_fidelity_permille: 995,
        rate_adaptation_efficiency_permille: 991,
        propagation_delay_ns: 1515,
    }];

    // Epoch regression check (requested 10 <= current 10)
    let res = engine.execute_full_hamc_lifecycle(
        PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(res.is_err());

    // Valid forward epoch transition
    let res = engine.execute_full_hamc_lifecycle(
        PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res.is_ok());

    // Second regression check (requested 11 <= current 11)
    let res2 = engine.execute_full_hamc_lifecycle(
        PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res2.is_err());
}
