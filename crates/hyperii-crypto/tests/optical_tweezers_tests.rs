#![forbid(unsafe_code)]
//! # Stage 179 Integration Tests: Optically Trapped Neutral Atom Optical Tweezers Array & Rydberg Quantum Logic Gate Mesh Engine

use hyperii_crypto::optical_tweezers::{
    make_test_optical_tweezers_node, OpticalTweezerCalibrationEntry, OpticalTweezersDescriptor,
    OpticalTweezersEngine, OpticalTweezersError, RydbergGateTelemetryEntry,
    FLAG_ALL_TWEEZERS_STAGES, MAX_TWEEZERS_LATENCY_NS, OPTICAL_TWEEZERS_MAGIC,
    OPTICAL_TWEEZERS_VERSION, OPTICAL_TWEEZERS_WIRE_LEN,
    PROFILE_CESIUM_133_RYDBERG_BLOCKADE_GATE_LATTICE, PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
    PROFILE_STRONTIUM_88_CLOCK_STATE_TWEEZERS, PROFILE_YTTERBIUM_171_NUCLEAR_SPIN_TWEEZER_MEM,
};

fn generate_test_calibrations(count: usize) -> Vec<OpticalTweezerCalibrationEntry> {
    (0..count)
        .map(|i| OpticalTweezerCalibrationEntry {
            tweezer_index: i as u32,
            trap_depth_uk: 800 + ((i % 10) as u32) * 50,
            tweezer_waist_nm: 1_200 + ((i % 5) as u32) * 50,
            cooling_temp_uk: 20 + ((i % 8) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<RydbergGateTelemetryEntry> {
    (0..count)
        .map(|i| RydbergGateTelemetryEntry {
            tweezer_index: i as u32,
            rydberg_blockade_radius_um: 8 + ((i % 5) as u32),
            two_qubit_gate_fidelity_permille: 990 + ((i % 8) as u32),
            rearrangement_filling_permille: 980 + ((i % 10) as u32) * 2,
        })
        .collect()
}

#[test]
fn integration_stage179_optical_tweezers_lifecycle() {
    let profiles = [
        PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
        PROFILE_CESIUM_133_RYDBERG_BLOCKADE_GATE_LATTICE,
        PROFILE_STRONTIUM_88_CLOCK_STATE_TWEEZERS,
        PROFILE_YTTERBIUM_171_NUCLEAR_SPIN_TWEEZER_MEM,
    ];

    let mut current_epoch = 100;
    let mut engine = OpticalTweezersEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_optical_tweezers_node((0x10 + step_idx) as u8);
        let node_b = make_test_optical_tweezers_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_tweezers_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), OPTICAL_TWEEZERS_WIRE_LEN);
        assert_eq!(desc.magic, OPTICAL_TWEEZERS_MAGIC);
        assert_eq!(desc.version, OPTICAL_TWEEZERS_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_TWEEZERS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.tweezer_atom_count, 64);
        assert!(desc.execution_latency_ns <= MAX_TWEEZERS_LATENCY_NS);

        let decoded =
            OpticalTweezersDescriptor::from_wire_bytes(&wire).expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage179_optical_tweezers_16_point_tamper_matrix() {
    let mut engine = OpticalTweezersEngine::new(42);
    let node_tx = make_test_optical_tweezers_node(0x31);
    let node_rx = make_test_optical_tweezers_node(0x32);

    let calibrations = generate_test_calibrations(32);
    let telemetry = generate_test_telemetry(32);

    let (_desc, wire) = engine
        .execute_full_tweezers_lifecycle(
            PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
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
        let res = OpticalTweezersDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage179_optical_tweezers_edge_cases_and_conformance() {
    let mut engine = OpticalTweezersEngine::new(10);
    let node_tx = make_test_optical_tweezers_node(0x41);
    let node_rx = make_test_optical_tweezers_node(0x42);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    // Mismatched lengths
    let mismatched_telemetry = generate_test_telemetry(8);
    let err_mismatch = engine.execute_full_tweezers_lifecycle(
        PROFILE_STRONTIUM_88_CLOCK_STATE_TWEEZERS,
        &calibrations,
        &mismatched_telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_mismatch,
        Err(OpticalTweezersError::MismatchedEntryCounts { .. })
    ));

    // Empty calibrations
    let empty_cals: Vec<OpticalTweezerCalibrationEntry> = Vec::new();
    let err_empty = engine.execute_full_tweezers_lifecycle(
        PROFILE_STRONTIUM_88_CLOCK_STATE_TWEEZERS,
        &empty_cals,
        &telemetry,
        11,
        &node_tx,
        &node_rx,
    );
    assert!(matches!(
        err_empty,
        Err(OpticalTweezersError::EmptyCalibrationEntries)
    ));

    // Endpoint collision
    let err_collision = engine.execute_full_tweezers_lifecycle(
        PROFILE_STRONTIUM_88_CLOCK_STATE_TWEEZERS,
        &calibrations,
        &telemetry,
        11,
        &node_tx,
        &node_tx,
    );
    assert!(matches!(
        err_collision,
        Err(OpticalTweezersError::EndpointCollision)
    ));

    // Out-of-order execution steps
    let mut state_engine = OpticalTweezersEngine::new(20);
    let step2_err = state_engine.step2_measure_rydberg_gates(&telemetry);
    assert!(matches!(
        step2_err,
        Err(OpticalTweezersError::InvalidStepSequence {
            expected_step: 1,
            current_step: 0
        })
    ));

    let step3_err = state_engine.step3_latch_tweezers_state(21, &node_tx, &node_rx);
    assert!(matches!(
        step3_err,
        Err(OpticalTweezersError::InvalidStepSequence {
            expected_step: 2,
            current_step: 0
        })
    ));
}
