#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_coherent_beam_combining_fabric::{
    make_test_hamz_node, HamzBeamCalibrationEntry, HamzBeamCombiningEngine, HamzBeamCombiningError,
    HamzBeamTelemetryEntry, HamzDescriptor, HAMZ_BEAM_COMBINING_MAGIC,
    HAMZ_BEAM_COMBINING_WIRE_LEN, MAX_HAMZ_LATENCY_NS, PROFILE_CV_ANYONIC_PHASED_ARRAY_SYNTHESIS,
    PROFILE_MULTI_APERTURE_COHERENT_BEAM_COMBINING, PROFILE_PLANETARY_COHERENT_OPTICAL_FEEDER_LINK,
    PROFILE_TRANS_ATMOSPHERIC_DEEP_SPACE_UPLINK,
};

#[test]
fn integration_stage274_hamz_coherent_beam_combining_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_MULTI_APERTURE_COHERENT_BEAM_COMBINING,
        PROFILE_CV_ANYONIC_PHASED_ARRAY_SYNTHESIS,
        PROFILE_TRANS_ATMOSPHERIC_DEEP_SPACE_UPLINK,
        PROFILE_PLANETARY_COHERENT_OPTICAL_FEEDER_LINK,
    ];

    let calibration: Vec<HamzBeamCalibrationEntry> = (1..=16).map(make_test_hamz_node).collect();
    let telemetry: Vec<HamzBeamTelemetryEntry> = (1..=16)
        .map(|i| HamzBeamTelemetryEntry {
            node_id: i,
            beam_combining_efficiency_permille: 920 + (i % 6) * 5,
            phase_locking_residual_urad: 80 + (i % 15) * 4,
            deep_space_channel_margin_db: 18 + (i % 10) * 2,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HamzBeamCombiningEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hamz_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 274 lifecycle execution failed");

        assert_eq!(wire.len(), HAMZ_BEAM_COMBINING_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMZ_BEAM_COMBINING_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_aperture_nodes_count, 16);
        assert!(desc.mean_beam_combining_efficiency_permille >= 920);
        assert!(desc.mean_trans_atmospheric_coupling_permille >= 800);
        assert!(desc.execution_latency_ns <= MAX_HAMZ_LATENCY_NS);

        let decoded =
            HamzDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage274_hamz_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HamzBeamCombiningEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<HamzBeamCalibrationEntry> = (1..=12).map(make_test_hamz_node).collect();
    let telemetry: Vec<HamzBeamTelemetryEntry> = (1..=12)
        .map(|i| HamzBeamTelemetryEntry {
            node_id: i,
            beam_combining_efficiency_permille: 935,
            phase_locking_residual_urad: 75,
            deep_space_channel_margin_db: 22,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hamz_lifecycle(
            PROFILE_MULTI_APERTURE_COHERENT_BEAM_COMBINING,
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
            HamzDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        HamzDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(HamzBeamCombiningError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage274_hamz_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = HamzBeamCombiningEngine::new(10).with_auth_key(auth_key);

    // Coupling efficiency out of bounds rejected (< 700 permille)
    let bad_cal = vec![HamzBeamCalibrationEntry {
        node_id: 1,
        aperture_phase_tracking_bandwidth_khz: 20,
        synthetic_aperture_gain_db: 35,
        trans_atmospheric_coupling_permille: 500, // < 700
    }];
    assert!(matches!(
        engine.initialize_beam_combining_mesh_and_calibration(
            PROFILE_TRANS_ATMOSPHERIC_DEEP_SPACE_UPLINK,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(HamzBeamCombiningError::TransAtmosphericCouplingOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_hamz_node(1), make_test_hamz_node(2)];
    let bad_tel = vec![
        HamzBeamTelemetryEntry {
            node_id: 1,
            beam_combining_efficiency_permille: 500, // < 750
            phase_locking_residual_urad: 80,
            deep_space_channel_margin_db: 20,
        },
        HamzBeamTelemetryEntry {
            node_id: 2,
            beam_combining_efficiency_permille: 930,
            phase_locking_residual_urad: 75,
            deep_space_channel_margin_db: 22,
        },
    ];
    let good_tel = vec![
        HamzBeamTelemetryEntry {
            node_id: 1,
            beam_combining_efficiency_permille: 925,
            phase_locking_residual_urad: 80,
            deep_space_channel_margin_db: 20,
        },
        HamzBeamTelemetryEntry {
            node_id: 2,
            beam_combining_efficiency_permille: 930,
            phase_locking_residual_urad: 75,
            deep_space_channel_margin_db: 22,
        },
    ];

    engine
        .initialize_beam_combining_mesh_and_calibration(
            PROFILE_TRANS_ATMOSPHERIC_DEEP_SPACE_UPLINK,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_beam_telemetry(&bad_tel),
        Err(HamzBeamCombiningError::CombiningEfficiencyOutOfBounds { .. })
    ));

    engine
        .resolve_beam_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100),
        Err(HamzBeamCombiningError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _wire) = engine.latch_state(11, 200).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
