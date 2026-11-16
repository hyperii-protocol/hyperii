#![forbid(unsafe_code)]
//! # Stage 204 Integration Tests: Multi-Core Fiber (MCF) Distributed 3D Shape & Curvature-Torsion Vector Mesh Engine

use hyperii_hnx::mcf_shape_sensing::{
    make_test_hdss_node, HdssCoreCalibrationEntry, HdssShapeSensingDescriptor,
    HdssShapeSensingEngine, HdssShapeSensingError, HdssShapeTelemetryEntry, FLAG_ALL_HDSS_STAGES,
    HDSS_SHAPE_SENSING_MAGIC, HDSS_SHAPE_SENSING_VERSION, HDSS_SHAPE_SENSING_WIRE_LEN,
    MAX_HDSS_LATENCY_NS, PROFILE_AEROSPACE_WING_AEROELASTIC_DEFLECTION_MESH,
    PROFILE_BOREHOLE_CONVERGENCE_GEOTECHNICAL_DEFORMATION_CHAIN,
    PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
    PROFILE_SUBSEA_UMBILICAL_CABLE_BENDING_TORSION_MONITOR,
};

fn generate_test_calibrations(count: usize) -> Vec<HdssCoreCalibrationEntry> {
    (0..count)
        .map(|i| HdssCoreCalibrationEntry {
            segment_index: i as u32,
            core_spacing_microns: 35 + ((i % 10) as u32),
            grating_central_wavelength_pm: 1_550_000 + ((i % 20) as u32) * 50,
            photoelastic_coefficient_scaled: 210 + ((i % 15) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HdssShapeTelemetryEntry> {
    (0..count)
        .map(|i| HdssShapeTelemetryEntry {
            segment_index: i as u32,
            curvature_millirad_per_meter: 80 + ((i % 30) as u32) * 5,
            torsion_millirad_per_meter: 30 + ((i % 20) as u32) * 3,
            local_bend_angle_millirad: 10 + ((i % 15) as u32) * 2,
        })
        .collect()
}

#[test]
fn integration_stage204_hdss_shape_sensing_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
        PROFILE_SUBSEA_UMBILICAL_CABLE_BENDING_TORSION_MONITOR,
        PROFILE_AEROSPACE_WING_AEROELASTIC_DEFLECTION_MESH,
        PROFILE_BOREHOLE_CONVERGENCE_GEOTECHNICAL_DEFORMATION_CHAIN,
    ];

    let mut current_epoch = 100;
    let mut engine = HdssShapeSensingEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hdss_node((0x10 + step_idx) as u8);
        let node_b = make_test_hdss_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hdss_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HDSS full lifecycle execution must succeed");

        assert_eq!(wire.len(), HDSS_SHAPE_SENSING_WIRE_LEN);
        assert_eq!(&wire[0..4], &HDSS_SHAPE_SENSING_MAGIC);
        assert_eq!(wire[4], HDSS_SHAPE_SENSING_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HDSS_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_fiber_segment_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HDSS_LATENCY_NS);

        let decoded = HdssShapeSensingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage204_hdss_shape_sensing_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HdssShapeSensingEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hdss_node(0x31);
    let node_b = make_test_hdss_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hdss_lifecycle(
            PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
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

        let res = HdssShapeSensingDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = HdssShapeSensingDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage204_hdss_shape_sensing_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HdssShapeSensingEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_hdss_node(0x44);
    let node_b = make_test_hdss_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_hdss_lifecycle(
            PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        HdssShapeSensingError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = HdssShapeSensingEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_hdss_lifecycle(
            PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        HdssShapeSensingError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
