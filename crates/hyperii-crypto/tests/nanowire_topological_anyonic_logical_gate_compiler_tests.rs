#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_logical_gate_compiler::{
    make_test_snac_node, SnacCompilerCalibrationEntry, SnacCompilerTelemetryEntry, SnacDescriptor,
    SnacLogicalGateCompilerEngine, SnacLogicalGateCompilerError, MAX_SNAC_LATENCY_NS,
    PROFILE_ANYONIC_BRAID_WORD_TOPOLOGICAL_COMPILATION,
    PROFILE_CRYOGENIC_PARALLEL_LOGICAL_CIRCUIT_SCHEDULER,
    PROFILE_ROSS_SELINGER_OPTIMAL_T_COUNT_SYNTHESIS, PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION,
    SNAC_LOGICAL_GATE_COMPILER_MAGIC, SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN,
};

#[test]
fn integration_stage263_snac_logical_gate_compiler_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION,
        PROFILE_ROSS_SELINGER_OPTIMAL_T_COUNT_SYNTHESIS,
        PROFILE_ANYONIC_BRAID_WORD_TOPOLOGICAL_COMPILATION,
        PROFILE_CRYOGENIC_PARALLEL_LOGICAL_CIRCUIT_SCHEDULER,
    ];

    let calibration: Vec<SnacCompilerCalibrationEntry> =
        (1..=16).map(make_test_snac_node).collect();
    let telemetry: Vec<SnacCompilerTelemetryEntry> = (1..=16)
        .map(|i| SnacCompilerTelemetryEntry {
            node_id: i,
            compiled_unitary_fidelity_permille: 993 + (i % 7),
            t_count_compression_efficiency_permille: 945 + (i % 10) * 5,
            logical_clock_overhead_factor: 10 + (i % 8),
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnacLogicalGateCompilerEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snac_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 263 lifecycle execution failed");

        assert_eq!(wire.len(), SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAC_LOGICAL_GATE_COMPILER_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_compiler_nodes_count, 16);
        assert!(desc.mean_compiled_unitary_fidelity_permille >= 990);
        assert!(desc.mean_t_count_compression_efficiency_permille >= 940);
        assert!(desc.execution_latency_ns <= MAX_SNAC_LATENCY_NS);

        let decoded =
            SnacDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage263_snac_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnacLogicalGateCompilerEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnacCompilerCalibrationEntry> =
        (1..=12).map(make_test_snac_node).collect();
    let telemetry: Vec<SnacCompilerTelemetryEntry> = (1..=12)
        .map(|i| SnacCompilerTelemetryEntry {
            node_id: i,
            compiled_unitary_fidelity_permille: 995,
            t_count_compression_efficiency_permille: 960,
            logical_clock_overhead_factor: 12,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snac_lifecycle(
            PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle failed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 144, 208];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;
        assert!(
            SnacDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnacDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnacLogicalGateCompilerError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage263_snac_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnacLogicalGateCompilerEngine::new(10).with_auth_key(auth_key);

    // Out-of-bounds epsilon rejected
    let bad_cal = vec![SnacCompilerCalibrationEntry {
        node_id: 1,
        target_synthesis_epsilon_ppb: 0,
        t_gate_depth_overhead: 50,
        logical_code_distance: 7,
    }];
    assert!(matches!(
        engine.initialize_compiler_lattice_and_calibration(
            PROFILE_ANYONIC_BRAID_WORD_TOPOLOGICAL_COMPILATION,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(SnacLogicalGateCompilerError::EpsilonOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_snac_node(1), make_test_snac_node(2)];
    let good_tel = vec![
        SnacCompilerTelemetryEntry {
            node_id: 1,
            compiled_unitary_fidelity_permille: 995,
            t_count_compression_efficiency_permille: 970,
            logical_clock_overhead_factor: 11,
        },
        SnacCompilerTelemetryEntry {
            node_id: 2,
            compiled_unitary_fidelity_permille: 996,
            t_count_compression_efficiency_permille: 975,
            logical_clock_overhead_factor: 12,
        },
    ];

    engine
        .initialize_compiler_lattice_and_calibration(
            PROFILE_ANYONIC_BRAID_WORD_TOPOLOGICAL_COMPILATION,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");
    engine
        .resolve_compilation_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    // Epoch regression rejected
    assert!(matches!(
        engine.latch_state(9, 100_000),
        Err(SnacLogicalGateCompilerError::NonMonotonicEpoch {
            current: 10,
            attempted: 9
        })
    ));

    // Monotonic advancement succeeds
    let (desc, _) = engine.latch_state(11, 100_000).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
