#![forbid(unsafe_code)]
//! # Stage 180 Integration Tests: Planar Penning Trap & Single-Electron Quantum Cyclotron Engine

use hyperii_hnx::planar_penning_trap::{
    make_test_penning_node, PenningEigenmodeTelemetryEntry, PenningTrapCalibrationEntry,
    PlanarPenningTrapDescriptor, PlanarPenningTrapEngine, PlanarPenningTrapError,
    FLAG_ALL_PENNING_STAGES, MAX_PENNING_LATENCY_NS, PLANAR_PENNING_TRAP_MAGIC,
    PLANAR_PENNING_TRAP_VERSION, PLANAR_PENNING_TRAP_WIRE_LEN,
    PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
    PROFILE_HIGHLY_CHARGED_ION_FREQUENCY_METROLOGY_TRAP,
    PROFILE_HIGH_PRECISION_ANTIPROTON_G_FACTOR_TRAP, PROFILE_SURFACE_ELECTRODE_CHIP_PENNING_ARRAY,
};

fn generate_test_calibrations(count: usize) -> Vec<PenningTrapCalibrationEntry> {
    (0..count)
        .map(|i| PenningTrapCalibrationEntry {
            trap_index: i as u32,
            magnetic_field_mt: 5_000 + ((i % 10) as u32) * 100,
            electric_potential_mv: 10_000 + ((i % 5) as u32) * 500,
            cyclotron_frequency_mhz: 140_000 + ((i % 10) as u32) * 1_000,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<PenningEigenmodeTelemetryEntry> {
    (0..count)
        .map(|i| PenningEigenmodeTelemetryEntry {
            trap_index: i as u32,
            axial_frequency_khz: 60_000 + ((i % 10) as u32) * 500,
            magnetron_frequency_khz: 12_000 + ((i % 10) as u32) * 100,
            cyclotron_quantum_number_n: (i % 5) as u32,
            operating_temp_mk: 50 + ((i % 10) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage180_penning_trap_lifecycle() {
    let profiles = [
        PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
        PROFILE_HIGH_PRECISION_ANTIPROTON_G_FACTOR_TRAP,
        PROFILE_HIGHLY_CHARGED_ION_FREQUENCY_METROLOGY_TRAP,
        PROFILE_SURFACE_ELECTRODE_CHIP_PENNING_ARRAY,
    ];

    let mut current_epoch = 100;
    let mut engine = PlanarPenningTrapEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_penning_node((0x10 + step_idx) as u8);
        let node_b = make_test_penning_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_penning_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), PLANAR_PENNING_TRAP_WIRE_LEN);
        assert_eq!(desc.magic, PLANAR_PENNING_TRAP_MAGIC);
        assert_eq!(desc.version, PLANAR_PENNING_TRAP_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_PENNING_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.trap_site_count, 64);
        assert!(desc.execution_latency_ns <= MAX_PENNING_LATENCY_NS);

        let decoded = PlanarPenningTrapDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage180_penning_trap_16_point_tamper_matrix() {
    let mut engine = PlanarPenningTrapEngine::new(42);
    let node_tx = make_test_penning_node(0x31);
    let node_rx = make_test_penning_node(0x32);

    let calibrations = generate_test_calibrations(32);
    let telemetry = generate_test_telemetry(32);

    let (_desc, wire) = engine
        .execute_full_penning_lifecycle(
            PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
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
        let res = PlanarPenningTrapDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage180_penning_trap_edge_cases_and_conformance() {
    let mut engine = PlanarPenningTrapEngine::new(10);
    let node_tx = make_test_penning_node(0x41);
    let node_rx = make_test_penning_node(0x42);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    // Mismatched lengths
    let mismatched_telemetry = generate_test_telemetry(8);
    let err_mismatch = engine.execute_full_penning_lifecycle(
        PROFILE_HIGH_PRECISION_ANTIPROTON_G_FACTOR_TRAP,
        &calibrations,
        &mismatched_telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_mismatch,
        Err(PlanarPenningTrapError::MismatchedEntryCounts { .. })
    ));

    // Empty calibrations
    let empty_cals: Vec<PenningTrapCalibrationEntry> = Vec::new();
    let err_empty = engine.execute_full_penning_lifecycle(
        PROFILE_HIGH_PRECISION_ANTIPROTON_G_FACTOR_TRAP,
        &empty_cals,
        &telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_empty,
        Err(PlanarPenningTrapError::EmptyCalibrationEntries)
    ));

    // Endpoint collision
    let err_collision = engine.execute_full_penning_lifecycle(
        PROFILE_HIGH_PRECISION_ANTIPROTON_G_FACTOR_TRAP,
        &calibrations,
        &telemetry,
        11,
        &node_tx,
        &node_tx,
    );
    assert!(matches!(
        err_collision,
        Err(PlanarPenningTrapError::EndpointCollision)
    ));

    // Out-of-order execution steps
    let mut state_engine = PlanarPenningTrapEngine::new(20);
    let step2_err = state_engine.step2_measure_eigenmodes(&telemetry);
    assert!(matches!(
        step2_err,
        Err(PlanarPenningTrapError::InvalidStepSequence {
            expected_step: 1,
            current_step: 0
        })
    ));

    let step3_err = state_engine.step3_latch_penning_state(21, &node_tx, &node_rx);
    assert!(matches!(
        step3_err,
        Err(PlanarPenningTrapError::InvalidStepSequence {
            expected_step: 2,
            current_step: 0
        })
    ));
}
