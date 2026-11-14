#![forbid(unsafe_code)]
//! # Stage 178 Integration Tests: Solid-State Nuclear Magnetic Resonance (NMR) Quantum Gyroscope & Hyperpolarized Spin Mesh Engine

use hyperii_hnx::nmr_quantum_gyro::{
    make_test_nmr_node, NmrGyroTelemetryEntry, NmrQuantumGyroDescriptor, NmrQuantumGyroEngine,
    NmrQuantumGyroError, NmrSpinCellCalibrationEntry, FLAG_ALL_NMR_STAGES, MAX_NMR_LATENCY_NS,
    NMR_QUANTUM_GYRO_MAGIC, NMR_QUANTUM_GYRO_VERSION, NMR_QUANTUM_GYRO_WIRE_LEN,
    PROFILE_DIAMOND_CARBON_13_HYPERPOLARIZED_CRYSTAL, PROFILE_HELIUM_3_METASTABILITY_EXCHANGE_PUMP,
    PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER, PROFILE_XENON_131_QUADRUPOLE_COMPENSATED_CELL,
};

fn generate_test_calibrations(count: usize) -> Vec<NmrSpinCellCalibrationEntry> {
    (0..count)
        .map(|i| NmrSpinCellCalibrationEntry {
            cell_index: i as u32,
            larmor_precession_frequency_hz: 5_000 + ((i % 10) as u32) * 100,
            hyperpolarization_permille: 700 + ((i % 20) as u32) * 10,
            transverse_relaxation_t2_ms: 2_000 + ((i % 10) as u32) * 200,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<NmrGyroTelemetryEntry> {
    (0..count)
        .map(|i| NmrGyroTelemetryEntry {
            cell_index: i as u32,
            angular_random_walk_udeg_rt_hr: 50 + ((i % 10) as u32) * 5,
            bias_instability_udeg_per_hr: 20 + ((i % 10) as u32) * 2,
            operating_temp_mk: 350_000,
        })
        .collect()
}

#[test]
fn integration_stage178_nmr_gyro_lifecycle() {
    let profiles = [
        PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
        PROFILE_XENON_131_QUADRUPOLE_COMPENSATED_CELL,
        PROFILE_HELIUM_3_METASTABILITY_EXCHANGE_PUMP,
        PROFILE_DIAMOND_CARBON_13_HYPERPOLARIZED_CRYSTAL,
    ];

    let mut current_epoch = 100;
    let mut engine = NmrQuantumGyroEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_nmr_node((0x10 + step_idx) as u8);
        let node_b = make_test_nmr_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_gyro_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), NMR_QUANTUM_GYRO_WIRE_LEN);
        assert_eq!(desc.magic, NMR_QUANTUM_GYRO_MAGIC);
        assert_eq!(desc.version, NMR_QUANTUM_GYRO_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_NMR_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.spin_cell_count, 64);
        assert!(desc.execution_latency_ns <= MAX_NMR_LATENCY_NS);

        let decoded =
            NmrQuantumGyroDescriptor::from_wire_bytes(&wire).expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage178_nmr_gyro_16_point_tamper_matrix() {
    let mut engine = NmrQuantumGyroEngine::new(42);
    let node_tx = make_test_nmr_node(0x31);
    let node_rx = make_test_nmr_node(0x32);

    let calibrations = generate_test_calibrations(32);
    let telemetry = generate_test_telemetry(32);

    let (_desc, wire) = engine
        .execute_full_gyro_lifecycle(
            PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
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
        let res = NmrQuantumGyroDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage178_nmr_gyro_edge_cases_and_conformance() {
    let mut engine = NmrQuantumGyroEngine::new(10);
    let node_tx = make_test_nmr_node(0x41);
    let node_rx = make_test_nmr_node(0x42);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    // Mismatched lengths
    let mismatched_telemetry = generate_test_telemetry(8);
    let err_mismatch = engine.execute_full_gyro_lifecycle(
        PROFILE_XENON_131_QUADRUPOLE_COMPENSATED_CELL,
        &calibrations,
        &mismatched_telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_mismatch,
        Err(NmrQuantumGyroError::MismatchedEntryCounts { .. })
    ));

    // Empty calibrations
    let empty_cals: Vec<NmrSpinCellCalibrationEntry> = Vec::new();
    let err_empty = engine.execute_full_gyro_lifecycle(
        PROFILE_XENON_131_QUADRUPOLE_COMPENSATED_CELL,
        &empty_cals,
        &telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_empty,
        Err(NmrQuantumGyroError::EmptyCalibrationEntries)
    ));

    // Endpoint collision
    let err_collision = engine.execute_full_gyro_lifecycle(
        PROFILE_XENON_131_QUADRUPOLE_COMPENSATED_CELL,
        &calibrations,
        &telemetry,
        11,
        &node_tx,
        &node_tx,
    );
    assert!(matches!(
        err_collision,
        Err(NmrQuantumGyroError::EndpointCollision)
    ));

    // Out-of-order execution steps
    let mut state_engine = NmrQuantumGyroEngine::new(20);
    let step2_err = state_engine.step2_measure_gyro_telemetry(&telemetry);
    assert!(matches!(
        step2_err,
        Err(NmrQuantumGyroError::InvalidStepSequence {
            expected_step: 1,
            current_step: 0
        })
    ));

    let step3_err = state_engine.step3_latch_gyro_state(21, &node_tx, &node_rx);
    assert!(matches!(
        step3_err,
        Err(NmrQuantumGyroError::InvalidStepSequence {
            expected_step: 2,
            current_step: 0
        })
    ));
}
