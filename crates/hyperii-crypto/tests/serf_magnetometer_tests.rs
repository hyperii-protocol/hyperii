#![forbid(unsafe_code)]
//! # Stage 181 Integration Tests: Spin-Exchange Relaxation-Free (SERF) Atomic Magnetometer Engine

use hyperii_crypto::serf_magnetometer::{
    make_test_serf_node, SerfCellCalibrationEntry, SerfMagnetometerDescriptor,
    SerfMagnetometerEngine, SerfMagnetometerError, SerfTelemetryEntry, FLAG_ALL_SERF_STAGES,
    MAX_SERF_LATENCY_NS, PROFILE_CESIUM_133_HIGH_BANDWIDTH_SERF_MAGNETOMETER,
    PROFILE_HYBRID_POTASSIUM_RUBIDIUM_SPIN_EXCHANGE_CELL,
    PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF,
    PROFILE_RUBIDIUM_87_MULTI_CHANNEL_BIOMAGNETIC_SERF, SERF_MAGNETOMETER_MAGIC,
    SERF_MAGNETOMETER_VERSION, SERF_MAGNETOMETER_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<SerfCellCalibrationEntry> {
    (0..count)
        .map(|i| SerfCellCalibrationEntry {
            cell_index: i as u32,
            cell_temperature_celsius: 170 + ((i % 25) as u32),
            transverse_relaxation_t2_ms: 120 + ((i % 40) as u32) * 5,
            pumping_polarization_permille: 920 + ((i % 8) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SerfTelemetryEntry> {
    (0..count)
        .map(|i| SerfTelemetryEntry {
            cell_index: i as u32,
            magnetic_sensitivity_ft_rt_hz: 3 + ((i % 12) as u32),
            residual_bias_field_pt: 80 + ((i % 30) as u32) * 10,
            optical_rotation_angle_urad: 1_200 + ((i % 20) as u32) * 100,
        })
        .collect()
}

#[test]
fn integration_stage181_serf_magnetometer_lifecycle() {
    let profiles = [
        PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF,
        PROFILE_RUBIDIUM_87_MULTI_CHANNEL_BIOMAGNETIC_SERF,
        PROFILE_CESIUM_133_HIGH_BANDWIDTH_SERF_MAGNETOMETER,
        PROFILE_HYBRID_POTASSIUM_RUBIDIUM_SPIN_EXCHANGE_CELL,
    ];

    let mut current_epoch = 100;
    let mut engine = SerfMagnetometerEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_serf_node((0x10 + step_idx) as u8);
        let node_b = make_test_serf_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_serf_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), SERF_MAGNETOMETER_WIRE_LEN);
        assert_eq!(desc.magic, SERF_MAGNETOMETER_MAGIC);
        assert_eq!(desc.version, SERF_MAGNETOMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SERF_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.vapor_cell_count, 64);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_SERF_LATENCY_NS);

        let decoded = SerfMagnetometerDescriptor::from_wire_bytes(&wire)
            .unwrap_or_else(|e| panic!("Deserialization error: {e:?}"));
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage181_serf_magnetometer_16_point_tamper_matrix() {
    let node_a = make_test_serf_node(0x42);
    let node_b = make_test_serf_node(0x43);
    let mut engine = SerfMagnetometerEngine::new(0);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_serf_lifecycle(
            PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF,
            &calibrations,
            &telemetry,
            1,
            &node_a,
            &node_b,
        )
        .expect("Full lifecycle execution failed");

    // Comprehensive 16-point offset matrix
    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = SerfMagnetometerDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage181_serf_magnetometer_edge_cases_and_conformance() {
    let node_a = make_test_serf_node(0xAA);
    let node_b = make_test_serf_node(0xBB);
    let mut engine = SerfMagnetometerEngine::new(50);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // 1. Strict lifecycle step order enforcement
    let mut bad_order_engine = SerfMagnetometerEngine::new(50);
    let tele_res = bad_order_engine.step2_measure_magnetic_telemetry(&telemetry);
    assert!(matches!(
        tele_res,
        Err(SerfMagnetometerError::InvalidLifecycleOrder { .. })
    ));

    let latch_res = bad_order_engine.step3_latch_serf_state(51, &node_a, &node_b);
    assert!(matches!(
        latch_res,
        Err(SerfMagnetometerError::InvalidLifecycleOrder { .. })
    ));

    // 2. Monotonic epoch progression enforcement
    engine
        .step1_calibrate_cells(
            PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF,
            &calibrations,
        )
        .expect("Calibration failed");
    engine
        .step2_measure_magnetic_telemetry(&telemetry)
        .expect("Telemetry measurement failed");

    let regressive_epoch_res = engine.step3_latch_serf_state(50, &node_a, &node_b);
    assert!(matches!(
        regressive_epoch_res,
        Err(SerfMagnetometerError::NonMonotonicEpoch { .. })
    ));

    // 3. Endpoint collision rejection
    let collision_res = engine.step3_latch_serf_state(51, &node_a, &node_a);
    assert!(matches!(
        collision_res,
        Err(SerfMagnetometerError::EndpointIdentityCollision)
    ));
}
