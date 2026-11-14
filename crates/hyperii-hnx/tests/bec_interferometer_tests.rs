#![forbid(unsafe_code)]
//! # Stage 182 Integration Tests: Bose-Einstein Condensate (BEC) Matter-Wave Interferometer Engine

use hyperii_hnx::bec_interferometer::{
    make_test_bec_node, BecCondensateCalibrationEntry, BecInterferometerDescriptor,
    BecInterferometerEngine, BecInterferometerError, BecMatterWaveTelemetryEntry,
    BEC_INTERFEROMETER_MAGIC, BEC_INTERFEROMETER_VERSION, BEC_INTERFEROMETER_WIRE_LEN,
    FLAG_ALL_BEC_STAGES, MAX_BEC_LATENCY_NS, PROFILE_CHIP_SCALE_ATOM_CHIP_PORTABLE_BEC_INERTIAL,
    PROFILE_POTASSIUM_41_TUNABLE_FESHBACH_INTERFEROMETER,
    PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC,
    PROFILE_SODIUM_23_ATOM_LASER_CONTINUOUS_OUTCOUPLER,
};

fn generate_test_calibrations(count: usize) -> Vec<BecCondensateCalibrationEntry> {
    (0..count)
        .map(|i| BecCondensateCalibrationEntry {
            site_index: i as u32,
            condensate_atom_count: 50_000 + ((i % 25) as u32) * 2_000,
            condensate_fraction_permille: 820 + ((i % 15) as u32) * 10,
            condensate_temperature_nk: 30 + ((i % 20) as u32) * 5,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<BecMatterWaveTelemetryEntry> {
    (0..count)
        .map(|i| BecMatterWaveTelemetryEntry {
            site_index: i as u32,
            bragg_pulse_recoil_velocity_um_s: 1_200 + ((i % 15) as u32) * 80,
            interferometer_baseline_time_ms: 80 + ((i % 25) as u32) * 15,
            fringe_visibility_permille: 750 + ((i % 20) as u32) * 10,
            gravitational_gradient_eotvos: 150 + ((i % 12) as u32) * 25,
        })
        .collect()
}

#[test]
fn integration_stage182_bec_interferometer_lifecycle() {
    let profiles = [
        PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC,
        PROFILE_SODIUM_23_ATOM_LASER_CONTINUOUS_OUTCOUPLER,
        PROFILE_POTASSIUM_41_TUNABLE_FESHBACH_INTERFEROMETER,
        PROFILE_CHIP_SCALE_ATOM_CHIP_PORTABLE_BEC_INERTIAL,
    ];

    let mut current_epoch = 100;
    let mut engine = BecInterferometerEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_bec_node((0x10 + step_idx) as u8);
        let node_b = make_test_bec_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_bec_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), BEC_INTERFEROMETER_WIRE_LEN);
        assert_eq!(desc.magic, BEC_INTERFEROMETER_MAGIC);
        assert_eq!(desc.version, BEC_INTERFEROMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_BEC_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.condensate_site_count, 64);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_BEC_LATENCY_NS);

        let decoded = BecInterferometerDescriptor::from_wire_bytes(&wire)
            .unwrap_or_else(|e| panic!("Deserialization error: {e:?}"));
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage182_bec_interferometer_16_point_tamper_matrix() {
    let node_a = make_test_bec_node(0x42);
    let node_b = make_test_bec_node(0x43);
    let mut engine = BecInterferometerEngine::new(0);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_bec_lifecycle(
            PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC,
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
        let res = BecInterferometerDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage182_bec_interferometer_edge_cases_and_conformance() {
    let node_a = make_test_bec_node(0xAA);
    let node_b = make_test_bec_node(0xBB);
    let mut engine = BecInterferometerEngine::new(50);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // 1. Strict lifecycle step order enforcement
    let mut bad_order_engine = BecInterferometerEngine::new(50);
    let tele_res = bad_order_engine.step2_measure_matter_wave_fringes(&telemetry);
    assert!(matches!(
        tele_res,
        Err(BecInterferometerError::InvalidLifecycleOrder { .. })
    ));

    let latch_res = bad_order_engine.step3_latch_bec_state(51, &node_a, &node_b);
    assert!(matches!(
        latch_res,
        Err(BecInterferometerError::InvalidLifecycleOrder { .. })
    ));

    // 2. Monotonic epoch progression enforcement
    engine
        .step1_calibrate_condensates(
            PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC,
            &calibrations,
        )
        .expect("Calibration failed");
    engine
        .step2_measure_matter_wave_fringes(&telemetry)
        .expect("Telemetry measurement failed");

    let regressive_epoch_res = engine.step3_latch_bec_state(50, &node_a, &node_b);
    assert!(matches!(
        regressive_epoch_res,
        Err(BecInterferometerError::NonMonotonicEpoch { .. })
    ));

    // 3. Endpoint collision rejection
    let collision_res = engine.step3_latch_bec_state(51, &node_a, &node_a);
    assert!(matches!(
        collision_res,
        Err(BecInterferometerError::EndpointIdentityCollision)
    ));
}
