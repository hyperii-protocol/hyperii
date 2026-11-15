#![forbid(unsafe_code)]
//! # Stage 192 Integration Tests: Distributed Polarization Crosstalk Analysis (DPXA) High-Birefringence Fiber Inspection Engine

use hyperii_hnx::dpxa_fiber_inspection::{
    make_test_dpxa_node, DpxaCrosstalkTelemetryEntry, DpxaFiberInspectionDescriptor,
    DpxaFiberInspectionEngine, DpxaFiberInspectionError, DpxaInterferometerCalibrationEntry,
    DPXA_FIBER_INSPECTION_MAGIC, DPXA_FIBER_INSPECTION_VERSION, DPXA_FIBER_INSPECTION_WIRE_LEN,
    FLAG_ALL_DPXA_STAGES, MAX_DPXA_LATENCY_NS,
    PROFILE_HIGH_RESOLUTION_WHITE_LIGHT_INTERFEROMETRIC_DPXA,
    PROFILE_LONG_HAUL_QUANTUM_KEY_DISTRIBUTION_BIREFRINGENCE_DPXA,
    PROFILE_MULTI_CORE_POLARIZATION_EXTINCTION_RATIO_ANALYSIS,
    PROFILE_POLARIZATION_MAINTAINING_FIBER_COUPLING_DPXA,
};

fn generate_test_calibrations(count: usize) -> Vec<DpxaInterferometerCalibrationEntry> {
    (0..count)
        .map(|i| DpxaInterferometerCalibrationEntry {
            point_index: i as u32,
            fiber_length_meters: 200 + ((i % 50) as u32) * 10,
            spatial_resolution_mm: 50 + ((i % 20) as u32) * 5,
            group_delay_difference_fs: 500 + ((i % 30) as u32) * 20,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<DpxaCrosstalkTelemetryEntry> {
    (0..count)
        .map(|i| DpxaCrosstalkTelemetryEntry {
            point_index: i as u32,
            polarization_crosstalk_cb: 2_500 + ((i % 30) as u32) * 50,
            polarization_extinction_ratio_permille: 950 + ((i % 10) as u32) * 4,
            birefringence_beat_length_mm: 20 + ((i % 15) as u32) * 2,
        })
        .collect()
}

#[test]
fn integration_stage192_dpxa_fiber_inspection_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_POLARIZATION_MAINTAINING_FIBER_COUPLING_DPXA,
        PROFILE_LONG_HAUL_QUANTUM_KEY_DISTRIBUTION_BIREFRINGENCE_DPXA,
        PROFILE_HIGH_RESOLUTION_WHITE_LIGHT_INTERFEROMETRIC_DPXA,
        PROFILE_MULTI_CORE_POLARIZATION_EXTINCTION_RATIO_ANALYSIS,
    ];

    let mut current_epoch = 100;
    let mut engine = DpxaFiberInspectionEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_dpxa_node((0x10 + step_idx) as u8);
        let node_b = make_test_dpxa_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_dpxa_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), DPXA_FIBER_INSPECTION_WIRE_LEN);
        assert_eq!(desc.magic, DPXA_FIBER_INSPECTION_MAGIC);
        assert_eq!(desc.version, DPXA_FIBER_INSPECTION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_DPXA_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_point_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_DPXA_LATENCY_NS);

        let decoded = DpxaFiberInspectionDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage192_dpxa_fiber_inspection_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_dpxa_node(0x33);
    let node_b = make_test_dpxa_node(0x77);

    let mut engine = DpxaFiberInspectionEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_dpxa_lifecycle(
            PROFILE_POLARIZATION_MAINTAINING_FIBER_COUPLING_DPXA,
            &calibrations,
            &telemetry,
            60,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        1,   // magic[1]
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // evaluated_point_count
        16,  // mean_fiber_length_meters
        20,  // mean_polarization_crosstalk_cb
        24,  // mean_polarization_extinction_ratio_permille
        40,  // execution_latency_ns
        48,  // tx_master_hgei[0]
        80,  // rx_target_hgei[0]
        112, // interferometer_calibration_merkle_root[0]
        144, // crosstalk_telemetry_digest[0]
        208, // keyed_blake3_mac[0]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        let res = DpxaFiberInspectionDescriptor::from_wire_bytes(&corrupted, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage192_dpxa_fiber_inspection_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = DpxaFiberInspectionEngine::new(10).with_auth_key(auth_key);
    let node_a = make_test_dpxa_node(0x42);
    let node_b = make_test_dpxa_node(0x84);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Identical endpoint rejection
    let res = engine.execute_full_dpxa_lifecycle(
        PROFILE_LONG_HAUL_QUANTUM_KEY_DISTRIBUTION_BIREFRINGENCE_DPXA,
        &calibrations,
        &telemetry,
        20,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res.unwrap_err(),
        DpxaFiberInspectionError::EndpointIdentityCollision
    );

    // Non-monotonic epoch rejection
    let res = engine.execute_full_dpxa_lifecycle(
        PROFILE_LONG_HAUL_QUANTUM_KEY_DISTRIBUTION_BIREFRINGENCE_DPXA,
        &calibrations,
        &telemetry,
        10,
        &node_a,
        &node_b,
    );
    assert_eq!(
        res.unwrap_err(),
        DpxaFiberInspectionError::NonMonotonicEpoch {
            last_epoch: 10,
            proposed: 10
        }
    );

    // Mismatched counts
    let extra_telemetry = generate_test_telemetry(10);
    let mut bad_engine = DpxaFiberInspectionEngine::new(0);
    bad_engine
        .step1_calibrate_interferometer(
            PROFILE_POLARIZATION_MAINTAINING_FIBER_COUPLING_DPXA,
            &calibrations,
        )
        .unwrap();
    let res = bad_engine.step2_measure_crosstalk_and_birefringence(&extra_telemetry);
    assert!(matches!(
        res,
        Err(DpxaFiberInspectionError::MismatchedEntryCount { .. })
    ));
}
