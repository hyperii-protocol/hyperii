#![forbid(unsafe_code)]
//! # Stage 208 Integration Tests: High-Altitude Pseudo-Satellite (HAPS) Stratospheric Coherent Free-Space Optical Routing Fabric

use hyperii_hnx::stratospheric_optical_routing::{
    make_test_haps_node, HapsGimbalCalibrationEntry, HapsLinkTelemetryEntry,
    HapsStratosphericRoutingDescriptor, HapsStratosphericRoutingEngine,
    HapsStratosphericRoutingError, FLAG_ALL_HAPS_STAGES, HAPS_STRATOSPHERIC_ROUTING_MAGIC,
    HAPS_STRATOSPHERIC_ROUTING_VERSION, HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN, MAX_HAPS_LATENCY_NS,
    PROFILE_DISASTER_RECOVERY_RAPID_DEPLOYMENT_HAPS_CONSTELLATION,
    PROFILE_HAPS_TO_GROUND_OPTICAL_GATEWAY_DOWNLINK, PROFILE_HAPS_TO_LEO_SATELLITE_FEEDER_UPLINK,
    PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH,
};

fn generate_test_calibrations(count: usize) -> Vec<HapsGimbalCalibrationEntry> {
    (0..count)
        .map(|i| HapsGimbalCalibrationEntry {
            gimbal_index: i as u32,
            coarse_azimuth_millirad: 1_000 + ((i % 20) as u32) * 50,
            coarse_elevation_millirad: 300 + ((i % 15) as u32) * 20,
            piezo_fine_steering_range_microrad: 100 + ((i % 10) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HapsLinkTelemetryEntry> {
    (0..count)
        .map(|i| HapsLinkTelemetryEntry {
            channel_index: i as u32,
            link_distance_km: 100 + ((i % 25) as u32) * 10,
            received_optical_power_nanowatts: 400 + ((i % 20) as u32) * 15,
            bit_error_rate_log10_scaled: 7 + ((i % 5) as u32),
        })
        .collect()
}

#[test]
fn integration_stage208_haps_stratospheric_routing_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH,
        PROFILE_HAPS_TO_LEO_SATELLITE_FEEDER_UPLINK,
        PROFILE_HAPS_TO_GROUND_OPTICAL_GATEWAY_DOWNLINK,
        PROFILE_DISASTER_RECOVERY_RAPID_DEPLOYMENT_HAPS_CONSTELLATION,
    ];

    let mut current_epoch = 100;
    let mut engine = HapsStratosphericRoutingEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_haps_node((0x10 + step_idx) as u8);
        let node_b = make_test_haps_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_haps_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HAPS full lifecycle execution must succeed");

        assert_eq!(wire.len(), HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAPS_STRATOSPHERIC_ROUTING_MAGIC);
        assert_eq!(wire[4], HAPS_STRATOSPHERIC_ROUTING_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HAPS_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_optical_link_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HAPS_LATENCY_NS);

        let decoded = HapsStratosphericRoutingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage208_haps_stratospheric_routing_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HapsStratosphericRoutingEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_haps_node(0x31);
    let node_b = make_test_haps_node(0x32);

    let (_desc, wire) = engine
        .execute_full_haps_lifecycle(
            PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = HapsStratosphericRoutingDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = HapsStratosphericRoutingDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage208_haps_stratospheric_routing_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HapsStratosphericRoutingEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_haps_node(0x44);
    let node_b = make_test_haps_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_haps_lifecycle(
            PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        HapsStratosphericRoutingError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = HapsStratosphericRoutingEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_haps_lifecycle(
            PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        HapsStratosphericRoutingError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
