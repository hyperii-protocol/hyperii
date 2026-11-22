#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_global_orchestration_fabric::{
    make_test_hamq_node, HamqCvGlobalOrchestrationEngine, HamqCvGlobalOrchestrationError,
    HamqDescriptor, HamqOrchestrationCalibrationEntry, HamqOrchestrationTelemetryEntry,
    HAMQ_GLOBAL_ORCHESTRATION_MAGIC, HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN, MAX_HAMQ_LATENCY_NS,
    PROFILE_CROSS_CONSTELLATION_ENTANGLEMENT_ORCHESTRATION,
    PROFILE_GLOBAL_MULTI_SHELL_QUANTUM_INTERNET, PROFILE_PLANETARY_ANYONIC_CONTROL_PLANE,
    PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR,
};

#[test]
fn integration_stage268_hamq_global_orchestration_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];

    let profiles = [
        PROFILE_GLOBAL_MULTI_SHELL_QUANTUM_INTERNET,
        PROFILE_PLANETARY_ANYONIC_CONTROL_PLANE,
        PROFILE_CROSS_CONSTELLATION_ENTANGLEMENT_ORCHESTRATION,
        PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR,
    ];

    let calibration: Vec<HamqOrchestrationCalibrationEntry> =
        (1..=16).map(make_test_hamq_node).collect();
    let telemetry: Vec<HamqOrchestrationTelemetryEntry> = (1..=16)
        .map(|i| HamqOrchestrationTelemetryEntry {
            node_id: i,
            end_to_end_entanglement_fidelity_permille: 993 + (i % 7),
            global_orchestration_availability_permille: 992 + (i % 8),
            control_plane_convergence_us: 250 + (i % 15) * 15,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HamqCvGlobalOrchestrationEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hamq_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 268 lifecycle execution failed");

        assert_eq!(wire.len(), HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMQ_GLOBAL_ORCHESTRATION_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_constellation_nodes_count, 16);
        assert!(desc.mean_end_to_end_entanglement_fidelity_permille >= 990);
        assert!(desc.mean_global_orchestration_availability_permille >= 990);
        assert!(desc.mean_quarter_millennium_finality_permille >= 960);
        assert!(desc.execution_latency_ns <= MAX_HAMQ_LATENCY_NS);

        let decoded =
            HamqDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage268_hamq_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x21u8; 32];
    let rx_target = [0x42u8; 32];
    let mut engine = HamqCvGlobalOrchestrationEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<HamqOrchestrationCalibrationEntry> =
        (1..=12).map(make_test_hamq_node).collect();
    let telemetry: Vec<HamqOrchestrationTelemetryEntry> = (1..=12)
        .map(|i| HamqOrchestrationTelemetryEntry {
            node_id: i,
            end_to_end_entanglement_fidelity_permille: 995,
            global_orchestration_availability_permille: 994,
            control_plane_convergence_us: 260,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hamq_lifecycle(
            PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR,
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
        tampered[offset] ^= 0x5A;
        assert!(
            HamqDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x7Fu8; 32];
    assert!(matches!(
        HamqDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(HamqCvGlobalOrchestrationError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage268_hamq_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x91u8; 32];
    let rx_target = [0xA2u8; 32];
    let mut engine = HamqCvGlobalOrchestrationEngine::new(10).with_auth_key(auth_key);

    // Out-of-bounds constellation coverage rejected
    let bad_cal = vec![HamqOrchestrationCalibrationEntry {
        node_id: 1,
        constellation_coverage_permille: 400,
        control_plane_quorum_permille: 950,
        global_mesh_capacity_kpps: 2500,
    }];
    assert!(matches!(
        engine.initialize_global_orchestration_mesh_and_calibration(
            PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(HamqCvGlobalOrchestrationError::CoverageOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_hamq_node(1), make_test_hamq_node(2)];
    let bad_tel = vec![
        HamqOrchestrationTelemetryEntry {
            node_id: 1,
            end_to_end_entanglement_fidelity_permille: 994,
            global_orchestration_availability_permille: 993,
            control_plane_convergence_us: 99_999,
        },
        HamqOrchestrationTelemetryEntry {
            node_id: 2,
            end_to_end_entanglement_fidelity_permille: 995,
            global_orchestration_availability_permille: 994,
            control_plane_convergence_us: 250,
        },
    ];
    let good_tel = vec![
        HamqOrchestrationTelemetryEntry {
            node_id: 1,
            end_to_end_entanglement_fidelity_permille: 994,
            global_orchestration_availability_permille: 993,
            control_plane_convergence_us: 240,
        },
        HamqOrchestrationTelemetryEntry {
            node_id: 2,
            end_to_end_entanglement_fidelity_permille: 995,
            global_orchestration_availability_permille: 994,
            control_plane_convergence_us: 250,
        },
    ];

    engine
        .initialize_global_orchestration_mesh_and_calibration(
            PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_orchestration_telemetry(&bad_tel),
        Err(HamqCvGlobalOrchestrationError::ConvergenceOutOfBounds { .. })
    ));

    engine
        .resolve_orchestration_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100_000),
        Err(HamqCvGlobalOrchestrationError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _) = engine.latch_state(11, 100_000).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
