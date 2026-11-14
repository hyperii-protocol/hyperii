#![forbid(unsafe_code)]
//! # Stage 177 Integration Tests: Cavity Optomechanical Phonon Laser & Coherent Acoustic Phonon Injection Mesh Engine

use hyperii_crypto::phonon_laser::{
    make_test_phonon_laser_node, PhononCavityCalibrationEntry, PhononLaserDescriptor,
    PhononLaserEngine, PhononLaserError, PhononLasingTelemetryEntry, FLAG_ALL_PHONON_STAGES,
    MAX_PHONON_LATENCY_NS, PHONON_LASER_MAGIC, PHONON_LASER_VERSION, PHONON_LASER_WIRE_LEN,
    PROFILE_GALLIUM_ARSENIDE_OPTO_ACOUSTIC_CAVITY, PROFILE_SILICA_MICROTOROID_PHONON_LASER,
    PROFILE_SILICON_PHONONIC_CRYSTAL_NANOBEAM_LASER,
    PROFILE_SUPERCONDUCTING_PIEZO_ACOUSTIC_INJECTOR,
};

fn generate_test_calibrations(count: usize) -> Vec<PhononCavityCalibrationEntry> {
    (0..count)
        .map(|i| PhononCavityCalibrationEntry {
            cavity_index: i as u32,
            lasing_frequency_mhz: 300 + ((i % 10) as u32) * 20,
            threshold_pump_power_uw: 1_000 + ((i % 5) as u32) * 200,
            acoustic_gain_db: 15 + ((i % 8) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<PhononLasingTelemetryEntry> {
    (0..count)
        .map(|i| PhononLasingTelemetryEntry {
            cavity_index: i as u32,
            lasing_linewidth_hz: 50 + ((i % 10) as u32) * 5,
            injected_phonon_flux_rate_khz: 100_000 + ((i % 10) as u32) * 10_000,
            operating_temp_mk: 50 + ((i % 10) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage177_phonon_laser_lifecycle() {
    let profiles = [
        PROFILE_SILICA_MICROTOROID_PHONON_LASER,
        PROFILE_GALLIUM_ARSENIDE_OPTO_ACOUSTIC_CAVITY,
        PROFILE_SILICON_PHONONIC_CRYSTAL_NANOBEAM_LASER,
        PROFILE_SUPERCONDUCTING_PIEZO_ACOUSTIC_INJECTOR,
    ];

    let mut current_epoch = 100;
    let mut engine = PhononLaserEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_phonon_laser_node((0x10 + step_idx) as u8);
        let node_b = make_test_phonon_laser_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_phonon_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), PHONON_LASER_WIRE_LEN);
        assert_eq!(desc.magic, PHONON_LASER_MAGIC);
        assert_eq!(desc.version, PHONON_LASER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_PHONON_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.cavity_count, 64);
        assert!(desc.execution_latency_ns <= MAX_PHONON_LATENCY_NS);

        let decoded =
            PhononLaserDescriptor::from_wire_bytes(&wire).expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage177_phonon_laser_16_point_tamper_matrix() {
    let mut engine = PhononLaserEngine::new(42);
    let node_tx = make_test_phonon_laser_node(0x31);
    let node_rx = make_test_phonon_laser_node(0x32);

    let calibrations = generate_test_calibrations(32);
    let telemetry = generate_test_telemetry(32);

    let (_desc, wire) = engine
        .execute_full_phonon_lifecycle(
            PROFILE_SILICA_MICROTOROID_PHONON_LASER,
            &calibrations,
            &telemetry,
            43,
            &node_tx,
            &node_rx,
        )
        .expect("Lifecycle failure");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = PhononLaserDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage177_phonon_laser_edge_cases_and_conformance() {
    let mut engine = PhononLaserEngine::new(10);
    let node_tx = make_test_phonon_laser_node(0x41);
    let node_rx = make_test_phonon_laser_node(0x42);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    // Mismatched lengths
    let mismatched_telemetry = generate_test_telemetry(8);
    let err_mismatch = engine.execute_full_phonon_lifecycle(
        PROFILE_SILICON_PHONONIC_CRYSTAL_NANOBEAM_LASER,
        &calibrations,
        &mismatched_telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_mismatch,
        Err(PhononLaserError::MismatchedEntryCounts { .. })
    ));

    // Empty calibrations
    let empty_cals: Vec<PhononCavityCalibrationEntry> = Vec::new();
    let err_empty = engine.execute_full_phonon_lifecycle(
        PROFILE_SILICON_PHONONIC_CRYSTAL_NANOBEAM_LASER,
        &empty_cals,
        &telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_empty,
        Err(PhononLaserError::EmptyCalibrationEntries)
    ));

    // Endpoint collision
    let err_collision = engine.execute_full_phonon_lifecycle(
        PROFILE_SILICON_PHONONIC_CRYSTAL_NANOBEAM_LASER,
        &calibrations,
        &telemetry,
        11,
        &node_tx,
        &node_tx,
    );
    assert!(matches!(
        err_collision,
        Err(PhononLaserError::EndpointCollision)
    ));

    // Out-of-order execution steps
    let mut state_engine = PhononLaserEngine::new(20);
    let step2_err = state_engine.step2_measure_phonon_lasing(&telemetry);
    assert!(matches!(
        step2_err,
        Err(PhononLaserError::InvalidStepSequence {
            expected_step: 1,
            current_step: 0
        })
    ));

    let step3_err = state_engine.step3_latch_phonon_state(21, &node_tx, &node_rx);
    assert!(matches!(
        step3_err,
        Err(PhononLaserError::InvalidStepSequence {
            expected_step: 2,
            current_step: 0
        })
    ));
}
