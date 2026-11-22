#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_fault_isolation_fabric::{
    make_test_hamf_node, HamfCvFaultIsolationEngine, HamfCvFaultIsolationError, HamfDescriptor,
    HamfFaultIsolationCalibrationEntry, HamfFaultIsolationTelemetryEntry,
    HAMF_FAULT_ISOLATION_MAGIC, HAMF_FAULT_ISOLATION_WIRE_LEN, MAX_HAMF_LATENCY_NS,
    PROFILE_REDUNDANT_OPTICAL_GROUND_STATION_HANDOVER,
    PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER, PROFILE_TOPOLOGICAL_BYZANTINE_FAULT_ISOLATION,
    PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING,
};

#[test]
fn integration_stage264_hamf_fault_isolation_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];

    let profiles = [
        PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER,
        PROFILE_TOPOLOGICAL_BYZANTINE_FAULT_ISOLATION,
        PROFILE_REDUNDANT_OPTICAL_GROUND_STATION_HANDOVER,
        PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING,
    ];

    let calibration: Vec<HamfFaultIsolationCalibrationEntry> =
        (1..=16).map(make_test_hamf_node).collect();
    let telemetry: Vec<HamfFaultIsolationTelemetryEntry> = (1..=16)
        .map(|i| HamfFaultIsolationTelemetryEntry {
            node_id: i,
            post_failover_fidelity_permille: 991 + (i % 8),
            fault_isolation_accuracy_permille: 990 + (i % 7),
            reroute_convergence_ns: 1200 + (i % 15) * 10,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HamfCvFaultIsolationEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hamf_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 264 lifecycle execution failed");

        assert_eq!(wire.len(), HAMF_FAULT_ISOLATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMF_FAULT_ISOLATION_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_failover_nodes_count, 16);
        assert!(desc.mean_post_failover_fidelity_permille >= 990);
        assert!(desc.mean_fault_isolation_accuracy_permille >= 988);
        assert!(desc.mean_zero_loss_continuity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_HAMF_LATENCY_NS);

        let decoded =
            HamfDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage264_hamf_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x21u8; 32];
    let rx_target = [0x42u8; 32];
    let mut engine = HamfCvFaultIsolationEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<HamfFaultIsolationCalibrationEntry> =
        (1..=12).map(make_test_hamf_node).collect();
    let telemetry: Vec<HamfFaultIsolationTelemetryEntry> = (1..=12)
        .map(|i| HamfFaultIsolationTelemetryEntry {
            node_id: i,
            post_failover_fidelity_permille: 994,
            fault_isolation_accuracy_permille: 992,
            reroute_convergence_ns: 1250,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hamf_lifecycle(
            PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER,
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
            HamfDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x7Fu8; 32];
    assert!(matches!(
        HamfDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(HamfCvFaultIsolationError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage264_hamf_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x91u8; 32];
    let rx_target = [0xA2u8; 32];
    let mut engine = HamfCvFaultIsolationEngine::new(10).with_auth_key(auth_key);

    // Out-of-bounds link redundancy margin rejected
    let bad_cal = vec![HamfFaultIsolationCalibrationEntry {
        node_id: 1,
        link_redundancy_margin_permille: 50,
        failover_detection_sensitivity_permille: 950,
        standby_coherence_reserve_us: 1500,
    }];
    assert!(matches!(
        engine.initialize_fault_isolation_mesh_and_calibration(
            PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(HamfCvFaultIsolationError::RedundancyMarginOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_hamf_node(1), make_test_hamf_node(2)];
    let good_tel = vec![
        HamfFaultIsolationTelemetryEntry {
            node_id: 1,
            post_failover_fidelity_permille: 993,
            fault_isolation_accuracy_permille: 991,
            reroute_convergence_ns: 1100,
        },
        HamfFaultIsolationTelemetryEntry {
            node_id: 2,
            post_failover_fidelity_permille: 994,
            fault_isolation_accuracy_permille: 992,
            reroute_convergence_ns: 1120,
        },
    ];

    engine
        .initialize_fault_isolation_mesh_and_calibration(
            PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");
    engine
        .resolve_failover_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    // Epoch regression rejected
    assert!(matches!(
        engine.latch_state(10, 100_000),
        Err(HamfCvFaultIsolationError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    // Monotonic advancement succeeds
    let (desc, _) = engine.latch_state(11, 100_000).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
