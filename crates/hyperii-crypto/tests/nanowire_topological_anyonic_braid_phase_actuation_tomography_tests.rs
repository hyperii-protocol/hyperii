#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_braid_phase_actuation_tomography::{
    make_test_snba_node, SnbaBraidCalibrationEntry, SnbaBraidTelemetryEntry,
    SnbaBraidTomographyEngine, SnbaBraidTomographyError, SnbaDescriptor, MAX_SNBA_LATENCY_NS,
    PROFILE_NON_ABELIAN_BRAID_PHASE_ACTUATION, PROFILE_QUANTUM_STATE_DENSITY_MATRIX_TOMOGRAPHY,
    PROFILE_REAL_TIME_PURITY_RECONSTRUCTION_MESH,
    PROFILE_TOPOLOGICAL_CLIFFORD_T_SYNTHESIS_VERIFICATION, SNBA_BRAID_TOMOGRAPHY_MAGIC,
    SNBA_BRAID_TOMOGRAPHY_WIRE_LEN,
};

#[test]
fn integration_stage275_snba_braid_phase_actuation_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_NON_ABELIAN_BRAID_PHASE_ACTUATION,
        PROFILE_QUANTUM_STATE_DENSITY_MATRIX_TOMOGRAPHY,
        PROFILE_TOPOLOGICAL_CLIFFORD_T_SYNTHESIS_VERIFICATION,
        PROFILE_REAL_TIME_PURITY_RECONSTRUCTION_MESH,
    ];

    let calibration: Vec<SnbaBraidCalibrationEntry> = (1..=16).map(make_test_snba_node).collect();
    let telemetry: Vec<SnbaBraidTelemetryEntry> = (1..=16)
        .map(|i| SnbaBraidTelemetryEntry {
            node_id: i,
            state_purity_permille: 935 + (i % 6) * 4,
            reconstruction_fidelity_permille: 915 + (i % 8) * 3,
            braid_phase_tracking_urad: 120 + (i % 15) * 8,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnbaBraidTomographyEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snba_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 275 lifecycle execution failed");

        assert_eq!(wire.len(), SNBA_BRAID_TOMOGRAPHY_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNBA_BRAID_TOMOGRAPHY_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_braid_nodes_count, 16);
        assert!(desc.mean_state_purity_permille >= 935);
        assert!(desc.mean_reconstruction_fidelity_permille >= 915);
        assert!(desc.execution_latency_ns <= MAX_SNBA_LATENCY_NS);

        let decoded =
            SnbaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage275_snba_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnbaBraidTomographyEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnbaBraidCalibrationEntry> = (1..=12).map(make_test_snba_node).collect();
    let telemetry: Vec<SnbaBraidTelemetryEntry> = (1..=12)
        .map(|i| SnbaBraidTelemetryEntry {
            node_id: i,
            state_purity_permille: 955,
            reconstruction_fidelity_permille: 935,
            braid_phase_tracking_urad: 140,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snba_lifecycle(
            PROFILE_NON_ABELIAN_BRAID_PHASE_ACTUATION,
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
            SnbaDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnbaDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnbaBraidTomographyError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage275_snba_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnbaBraidTomographyEngine::new(10).with_auth_key(auth_key);

    // Bandwidth out of bounds rejected (< 50 kHz)
    let bad_cal = vec![SnbaBraidCalibrationEntry {
        node_id: 1,
        actuation_bandwidth_khz: 10, // < 50
        fisher_information_density: 5000,
        braid_phase_precision_urad: 100,
    }];
    assert!(matches!(
        engine.initialize_braid_actuation_and_calibration(
            PROFILE_TOPOLOGICAL_CLIFFORD_T_SYNTHESIS_VERIFICATION,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(SnbaBraidTomographyError::ActuationBandwidthOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_snba_node(1), make_test_snba_node(2)];
    let bad_tel = vec![
        SnbaBraidTelemetryEntry {
            node_id: 1,
            state_purity_permille: 700, // < 920
            reconstruction_fidelity_permille: 930,
            braid_phase_tracking_urad: 120,
        },
        SnbaBraidTelemetryEntry {
            node_id: 2,
            state_purity_permille: 950,
            reconstruction_fidelity_permille: 935,
            braid_phase_tracking_urad: 125,
        },
    ];
    let good_tel = vec![
        SnbaBraidTelemetryEntry {
            node_id: 1,
            state_purity_permille: 945,
            reconstruction_fidelity_permille: 925,
            braid_phase_tracking_urad: 120,
        },
        SnbaBraidTelemetryEntry {
            node_id: 2,
            state_purity_permille: 950,
            reconstruction_fidelity_permille: 930,
            braid_phase_tracking_urad: 125,
        },
    ];

    engine
        .initialize_braid_actuation_and_calibration(
            PROFILE_TOPOLOGICAL_CLIFFORD_T_SYNTHESIS_VERIFICATION,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_tomography_telemetry(&bad_tel),
        Err(SnbaBraidTomographyError::StatePurityOutOfBounds { .. })
    ));

    engine
        .resolve_tomography_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100),
        Err(SnbaBraidTomographyError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _wire) = engine.latch_state(11, 200).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
