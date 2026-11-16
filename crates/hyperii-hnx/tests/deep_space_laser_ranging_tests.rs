#![forbid(unsafe_code)]
//! # Stage 210 Integration Tests: Deep-Space Coherent Laser Ranging & Autonomous Orbit Determination Mesh Engine

use hyperii_hnx::deep_space_laser_ranging::{
    make_test_dclr_node, DclrLaserRangingDescriptor, DclrLaserRangingEngine, DclrLaserRangingError,
    DclrRangingTelemetryEntry, DclrTransponderCalibrationEntry, DCLR_LASER_RANGING_MAGIC,
    DCLR_LASER_RANGING_VERSION, DCLR_LASER_RANGING_WIRE_LEN, FLAG_ALL_DCLR_STAGES,
    MAX_DCLR_LATENCY_NS, PROFILE_AUTONOMOUS_CONSTELLATION_RELATIVISTIC_ORBIT_MESH,
    PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING,
    PROFILE_LAGRANGE_POINT_OPTICAL_TIME_TRANSFER_BEACON,
    PROFILE_PLANETARY_GRAVITATIONAL_FIELD_MAPPING_CROSS_LINK,
};

fn generate_test_calibrations(count: usize) -> Vec<DclrTransponderCalibrationEntry> {
    (0..count)
        .map(|i| DclrTransponderCalibrationEntry {
            transponder_id: i as u32,
            laser_wavelength_pm: 1_064_000 + ((i % 10) as u32) * 100,
            internal_delay_calibration_ps: 200 + ((i % 15) as u32) * 10,
            optical_frequency_comb_stability_scaled: 1_000 + ((i % 20) as u32) * 20,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<DclrRangingTelemetryEntry> {
    (0..count)
        .map(|i| DclrRangingTelemetryEntry {
            arc_id: i as u32,
            two_way_tof_ns: 1_000_000 + ((i % 25) as u32) * 1_000,
            doppler_shift_hz: 40_000 + ((i % 20) as u32) * 500,
            shapiro_delay_ps: 10_000 + ((i % 30) as u32) * 200,
        })
        .collect()
}

#[test]
fn integration_stage210_dclr_laser_ranging_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING,
        PROFILE_AUTONOMOUS_CONSTELLATION_RELATIVISTIC_ORBIT_MESH,
        PROFILE_LAGRANGE_POINT_OPTICAL_TIME_TRANSFER_BEACON,
        PROFILE_PLANETARY_GRAVITATIONAL_FIELD_MAPPING_CROSS_LINK,
    ];

    let mut current_epoch = 100;
    let mut engine = DclrLaserRangingEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_dclr_node((0x10 + step_idx) as u8);
        let node_b = make_test_dclr_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_dclr_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("DCLR full lifecycle execution must succeed");

        assert_eq!(wire.len(), DCLR_LASER_RANGING_WIRE_LEN);
        assert_eq!(&wire[0..4], &DCLR_LASER_RANGING_MAGIC);
        assert_eq!(wire[4], DCLR_LASER_RANGING_VERSION);
        assert_eq!(wire[5], FLAG_ALL_DCLR_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_deep_space_ranging_arc_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_DCLR_LATENCY_NS);

        let decoded = DclrLaserRangingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage210_dclr_laser_ranging_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = DclrLaserRangingEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_dclr_node(0x31);
    let node_b = make_test_dclr_node(0x32);

    let (_desc, wire) = engine
        .execute_full_dclr_lifecycle(
            PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING,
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

        let res = DclrLaserRangingDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = DclrLaserRangingDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage210_dclr_laser_ranging_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = DclrLaserRangingEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_dclr_node(0x44);
    let node_b = make_test_dclr_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_dclr_lifecycle(
            PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        DclrLaserRangingError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = DclrLaserRangingEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_dclr_lifecycle(
            PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        DclrLaserRangingError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
