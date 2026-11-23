#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_non_local_parity_transduction::{
    make_test_snap_node, SnapDescriptor, SnapNonLocalParityError,
    SnapNonLocalParityTransductionEngine, SnapParityCalibrationEntry, SnapParityTelemetryEntry,
    MAX_SNAP_LATENCY_NS, PROFILE_CRYOGENIC_PHOTONIC_ANYONIC_CONVERSION,
    PROFILE_FAULT_TOLERANT_BRAID_DISTRIBUTION, PROFILE_MULTI_QUBIT_STABILIZER_TELEPORTATION,
    PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION, SNAP_NON_LOCAL_PARITY_MAGIC,
    SNAP_NON_LOCAL_PARITY_WIRE_LEN,
};

#[test]
fn integration_stage271_snap_non_local_parity_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION,
        PROFILE_MULTI_QUBIT_STABILIZER_TELEPORTATION,
        PROFILE_CRYOGENIC_PHOTONIC_ANYONIC_CONVERSION,
        PROFILE_FAULT_TOLERANT_BRAID_DISTRIBUTION,
    ];

    let calibration: Vec<SnapParityCalibrationEntry> = (1..=16).map(make_test_snap_node).collect();
    let telemetry: Vec<SnapParityTelemetryEntry> = (1..=16)
        .map(|i| SnapParityTelemetryEntry {
            node_id: i,
            non_local_parity_fidelity_permille: 982 + (i % 6) * 2,
            entanglement_rate_khz: 1500 + (i % 15) * 100,
            logical_bell_purity_permille: 965 + (i % 7) * 4,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine =
            SnapNonLocalParityTransductionEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snap_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 271 lifecycle execution failed");

        assert_eq!(wire.len(), SNAP_NON_LOCAL_PARITY_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAP_NON_LOCAL_PARITY_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_transduction_nodes_count, 16);
        assert!(desc.mean_non_local_parity_fidelity_permille >= 980);
        assert!(desc.mean_entanglement_rate_khz >= 1500);
        assert!(desc.mean_transduction_efficiency_permille >= 850);
        assert!(desc.execution_latency_ns <= MAX_SNAP_LATENCY_NS);

        let decoded =
            SnapDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage271_snap_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnapNonLocalParityTransductionEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnapParityCalibrationEntry> = (1..=12).map(make_test_snap_node).collect();
    let telemetry: Vec<SnapParityTelemetryEntry> = (1..=12)
        .map(|i| SnapParityTelemetryEntry {
            node_id: i,
            non_local_parity_fidelity_permille: 985,
            entanglement_rate_khz: 2000,
            logical_bell_purity_permille: 970,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snap_lifecycle(
            PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION,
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
            SnapDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnapDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnapNonLocalParityError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage271_snap_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnapNonLocalParityTransductionEngine::new(10).with_auth_key(auth_key);

    // Efficiency out of bounds rejected (< 750 permille)
    let bad_cal = vec![SnapParityCalibrationEntry {
        node_id: 1,
        transduction_efficiency_permille: 500,
        phase_stability_urad: 100,
        crosstalk_suppression_db: 50,
    }];
    assert!(matches!(
        engine.initialize_parity_transduction_and_calibration(
            PROFILE_CRYOGENIC_PHOTONIC_ANYONIC_CONVERSION,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(SnapNonLocalParityError::TransductionEfficiencyOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_snap_node(1), make_test_snap_node(2)];
    let bad_tel = vec![
        SnapParityTelemetryEntry {
            node_id: 1,
            non_local_parity_fidelity_permille: 600, // < 850
            entanglement_rate_khz: 1000,
            logical_bell_purity_permille: 950,
        },
        SnapParityTelemetryEntry {
            node_id: 2,
            non_local_parity_fidelity_permille: 980,
            entanglement_rate_khz: 1200,
            logical_bell_purity_permille: 960,
        },
    ];
    let good_tel = vec![
        SnapParityTelemetryEntry {
            node_id: 1,
            non_local_parity_fidelity_permille: 980,
            entanglement_rate_khz: 1000,
            logical_bell_purity_permille: 950,
        },
        SnapParityTelemetryEntry {
            node_id: 2,
            non_local_parity_fidelity_permille: 985,
            entanglement_rate_khz: 1200,
            logical_bell_purity_permille: 960,
        },
    ];

    engine
        .initialize_parity_transduction_and_calibration(
            PROFILE_CRYOGENIC_PHOTONIC_ANYONIC_CONVERSION,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_parity_telemetry(&bad_tel),
        Err(SnapNonLocalParityError::ParityFidelityOutOfBounds { .. })
    ));

    engine
        .resolve_parity_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100),
        Err(SnapNonLocalParityError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _wire) = engine.latch_state(11, 200).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
