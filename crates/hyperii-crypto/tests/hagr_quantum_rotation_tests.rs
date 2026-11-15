#![forbid(unsafe_code)]
//! # Stage 191 Integration Tests: Cold Atomic Vapor Cell Magneto-Optical Rotation & Sagnac Quantum Rotation Sensor Engine

use hyperii_crypto::hagr_quantum_rotation::{
    make_test_hagr_node, HagrPumpingCalibrationEntry, HagrQuantumRotationDescriptor,
    HagrQuantumRotationEngine, HagrQuantumRotationError, HagrRotationTelemetryEntry,
    FLAG_ALL_HAGR_STAGES, HAGR_QUANTUM_ROTATION_MAGIC, HAGR_QUANTUM_ROTATION_VERSION,
    HAGR_QUANTUM_ROTATION_WIRE_LEN, MAX_HAGR_LATENCY_NS,
    PROFILE_CESIUM_133_SAGNAC_QUANTUM_GYROSCOPE,
    PROFILE_COLD_ATOM_INTERFEROMETRIC_INERTIAL_MEASUREMENT,
    PROFILE_CO_MAGNETOMETER_NUCLEAR_SPIN_PRECESSION,
    PROFILE_RUBIDIUM_87_VAPOR_CELL_MAGNETO_OPTICAL_ROTATION,
};

fn generate_test_calibrations(count: usize) -> Vec<HagrPumpingCalibrationEntry> {
    (0..count)
        .map(|i| HagrPumpingCalibrationEntry {
            channel_index: i as u32,
            optical_depth_scaled: 500 + ((i % 30) as u32) * 20,
            polarization_pumping_permille: 950 + ((i % 10) as u32) * 4,
            magnetic_field_sensitivity_ft_rt_hz: 20 + ((i % 15) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HagrRotationTelemetryEntry> {
    (0..count)
        .map(|i| HagrRotationTelemetryEntry {
            channel_index: i as u32,
            sagnac_rotation_rate_ndeg_s: 2_000 + ((i % 25) as u32) * 100,
            bias_instability_ndeg_rt_hr: 30 + ((i % 20) as u32) * 5,
            scale_factor_stability_ppm: 40 + ((i % 15) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage191_hagr_quantum_rotation_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_RUBIDIUM_87_VAPOR_CELL_MAGNETO_OPTICAL_ROTATION,
        PROFILE_CESIUM_133_SAGNAC_QUANTUM_GYROSCOPE,
        PROFILE_COLD_ATOM_INTERFEROMETRIC_INERTIAL_MEASUREMENT,
        PROFILE_CO_MAGNETOMETER_NUCLEAR_SPIN_PRECESSION,
    ];

    let mut current_epoch = 100;
    let mut engine = HagrQuantumRotationEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hagr_node((0x10 + step_idx) as u8);
        let node_b = make_test_hagr_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hagr_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), HAGR_QUANTUM_ROTATION_WIRE_LEN);
        assert_eq!(desc.magic, HAGR_QUANTUM_ROTATION_MAGIC);
        assert_eq!(desc.version, HAGR_QUANTUM_ROTATION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAGR_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_channel_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HAGR_LATENCY_NS);

        let decoded = HagrQuantumRotationDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage191_hagr_quantum_rotation_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_hagr_node(0x33);
    let node_b = make_test_hagr_node(0x77);

    let mut engine = HagrQuantumRotationEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_hagr_lifecycle(
            PROFILE_RUBIDIUM_87_VAPOR_CELL_MAGNETO_OPTICAL_ROTATION,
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
        12,  // evaluated_channel_count
        16,  // mean_optical_depth_scaled
        20,  // mean_polarization_pumping_permille
        28,  // mean_sagnac_rotation_rate_ndeg_s
        40,  // execution_latency_ns
        48,  // tx_master_hgei[0]
        80,  // rx_target_hgei[0]
        112, // pumping_calibration_merkle_root[0]
        144, // rotation_telemetry_digest[0]
        208, // keyed_blake3_mac[0]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        let res = HagrQuantumRotationDescriptor::from_wire_bytes(&corrupted, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage191_hagr_quantum_rotation_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HagrQuantumRotationEngine::new(10).with_auth_key(auth_key);
    let node_a = make_test_hagr_node(0x42);
    let node_b = make_test_hagr_node(0x84);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Identical endpoint rejection
    let res = engine.execute_full_hagr_lifecycle(
        PROFILE_CESIUM_133_SAGNAC_QUANTUM_GYROSCOPE,
        &calibrations,
        &telemetry,
        20,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res.unwrap_err(),
        HagrQuantumRotationError::EndpointIdentityCollision
    );

    // Non-monotonic epoch rejection
    let res = engine.execute_full_hagr_lifecycle(
        PROFILE_CESIUM_133_SAGNAC_QUANTUM_GYROSCOPE,
        &calibrations,
        &telemetry,
        10,
        &node_a,
        &node_b,
    );
    assert_eq!(
        res.unwrap_err(),
        HagrQuantumRotationError::NonMonotonicEpoch {
            last_epoch: 10,
            proposed: 10
        }
    );

    // Mismatched counts
    let extra_telemetry = generate_test_telemetry(10);
    let mut bad_engine = HagrQuantumRotationEngine::new(0);
    bad_engine
        .step1_calibrate_optical_pumping(
            PROFILE_RUBIDIUM_87_VAPOR_CELL_MAGNETO_OPTICAL_ROTATION,
            &calibrations,
        )
        .unwrap();
    let res = bad_engine.step2_measure_sagnac_rotation(&extra_telemetry);
    assert!(matches!(
        res,
        Err(HagrQuantumRotationError::MismatchedEntryCount { .. })
    ));
}
