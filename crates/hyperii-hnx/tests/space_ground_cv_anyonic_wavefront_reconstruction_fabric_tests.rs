#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_wavefront_reconstruction_fabric::{
    make_test_hamw_node, HamwDescriptor, HamwWavefrontCalibrationEntry,
    HamwWavefrontReconstructionEngine, HamwWavefrontReconstructionError,
    HamwWavefrontTelemetryEntry, HAMW_WAVEFRONT_RECONSTRUCTION_MAGIC,
    HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN, MAX_HAMW_LATENCY_NS,
    PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION,
    PROFILE_HIGH_ALTITUDE_AERO_OPTICAL_ADAPTIVE_OPTICS,
    PROFILE_INTER_CONSTELLATION_COHERENT_BEAM_SHAPING, PROFILE_TURBULENCE_PHASE_CORRECTION_MESH,
};

#[test]
fn integration_stage272_hamw_wavefront_reconstruction_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION,
        PROFILE_TURBULENCE_PHASE_CORRECTION_MESH,
        PROFILE_INTER_CONSTELLATION_COHERENT_BEAM_SHAPING,
        PROFILE_HIGH_ALTITUDE_AERO_OPTICAL_ADAPTIVE_OPTICS,
    ];

    let calibration: Vec<HamwWavefrontCalibrationEntry> =
        (1..=16).map(make_test_hamw_node).collect();
    let telemetry: Vec<HamwWavefrontTelemetryEntry> = (1..=16)
        .map(|i| HamwWavefrontTelemetryEntry {
            node_id: i,
            strehl_ratio_permille: 920 + (i % 6) * 5,
            wavefront_rms_error_nm: 25 + (i % 15) * 3,
            scintillation_index_permille: 15 + (i % 10) * 2,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HamwWavefrontReconstructionEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hamw_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 272 lifecycle execution failed");

        assert_eq!(wire.len(), HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMW_WAVEFRONT_RECONSTRUCTION_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_wavefront_nodes_count, 16);
        assert!(desc.mean_strehl_ratio_permille >= 920);
        assert!(desc.mean_beam_coupling_efficiency_permille >= 850);
        assert!(desc.execution_latency_ns <= MAX_HAMW_LATENCY_NS);

        let decoded =
            HamwDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage272_hamw_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HamwWavefrontReconstructionEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<HamwWavefrontCalibrationEntry> =
        (1..=12).map(make_test_hamw_node).collect();
    let telemetry: Vec<HamwWavefrontTelemetryEntry> = (1..=12)
        .map(|i| HamwWavefrontTelemetryEntry {
            node_id: i,
            strehl_ratio_permille: 935,
            wavefront_rms_error_nm: 28,
            scintillation_index_permille: 18,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hamw_lifecycle(
            PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION,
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
            HamwDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        HamwDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(HamwWavefrontReconstructionError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage272_hamw_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = HamwWavefrontReconstructionEngine::new(10).with_auth_key(auth_key);

    // Coupling efficiency out of bounds rejected (< 700 permille)
    let bad_cal = vec![HamwWavefrontCalibrationEntry {
        node_id: 1,
        actuator_response_khz: 10,
        isoplanatic_angle_urad: 30,
        beam_coupling_efficiency_permille: 500,
    }];
    assert!(matches!(
        engine.initialize_wavefront_mesh_and_calibration(
            PROFILE_INTER_CONSTELLATION_COHERENT_BEAM_SHAPING,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(HamwWavefrontReconstructionError::BeamCouplingOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_hamw_node(1), make_test_hamw_node(2)];
    let bad_tel = vec![
        HamwWavefrontTelemetryEntry {
            node_id: 1,
            strehl_ratio_permille: 500, // < 750
            wavefront_rms_error_nm: 25,
            scintillation_index_permille: 15,
        },
        HamwWavefrontTelemetryEntry {
            node_id: 2,
            strehl_ratio_permille: 930,
            wavefront_rms_error_nm: 30,
            scintillation_index_permille: 20,
        },
    ];
    let good_tel = vec![
        HamwWavefrontTelemetryEntry {
            node_id: 1,
            strehl_ratio_permille: 925,
            wavefront_rms_error_nm: 25,
            scintillation_index_permille: 15,
        },
        HamwWavefrontTelemetryEntry {
            node_id: 2,
            strehl_ratio_permille: 930,
            wavefront_rms_error_nm: 30,
            scintillation_index_permille: 20,
        },
    ];

    engine
        .initialize_wavefront_mesh_and_calibration(
            PROFILE_INTER_CONSTELLATION_COHERENT_BEAM_SHAPING,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_wavefront_telemetry(&bad_tel),
        Err(HamwWavefrontReconstructionError::StrehlRatioOutOfBounds { .. })
    ));

    engine
        .resolve_wavefront_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100),
        Err(HamwWavefrontReconstructionError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _wire) = engine.latch_state(11, 200).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
