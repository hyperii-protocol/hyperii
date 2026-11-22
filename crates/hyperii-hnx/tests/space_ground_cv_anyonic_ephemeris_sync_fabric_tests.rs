#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_ephemeris_sync_fabric::{
    make_test_hame_node, HameCvEphemerisSyncEngine, HameCvEphemerisSyncError, HameDescriptor,
    HameEphemerisCalibrationEntry, HameEphemerisTelemetryEntry, HAME_EPHEMERIS_SYNC_MAGIC,
    HAME_EPHEMERIS_SYNC_WIRE_LEN, MAX_HAME_LATENCY_NS,
    PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC, PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION,
    PROFILE_MULTI_SHELL_ORBITAL_HANDOVER_SYNC, PROFILE_RELATIVISTIC_SHAPIRO_DELAY_TRACKING,
};

#[test]
fn integration_stage266_hame_ephemeris_sync_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];

    let profiles = [
        PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION,
        PROFILE_RELATIVISTIC_SHAPIRO_DELAY_TRACKING,
        PROFILE_MULTI_SHELL_ORBITAL_HANDOVER_SYNC,
        PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC,
    ];

    let calibration: Vec<HameEphemerisCalibrationEntry> =
        (1..=16).map(make_test_hame_node).collect();
    let telemetry: Vec<HameEphemerisTelemetryEntry> = (1..=16)
        .map(|i| HameEphemerisTelemetryEntry {
            node_id: i,
            phase_locked_channel_fidelity_permille: 992 + (i % 8),
            carrier_sync_stability_permille: 990 + (i % 8),
            residual_phase_jitter_urad: 15 + (i % 15) * 2,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HameCvEphemerisSyncEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hame_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 266 lifecycle execution failed");

        assert_eq!(wire.len(), HAME_EPHEMERIS_SYNC_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAME_EPHEMERIS_SYNC_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_orbital_nodes_count, 16);
        assert!(desc.mean_phase_locked_channel_fidelity_permille >= 990);
        assert!(desc.mean_carrier_sync_stability_permille >= 988);
        assert!(desc.mean_ephemeris_lock_continuity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_HAME_LATENCY_NS);

        let decoded =
            HameDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage266_hame_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x21u8; 32];
    let rx_target = [0x42u8; 32];
    let mut engine = HameCvEphemerisSyncEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<HameEphemerisCalibrationEntry> =
        (1..=12).map(make_test_hame_node).collect();
    let telemetry: Vec<HameEphemerisTelemetryEntry> = (1..=12)
        .map(|i| HameEphemerisTelemetryEntry {
            node_id: i,
            phase_locked_channel_fidelity_permille: 994,
            carrier_sync_stability_permille: 992,
            residual_phase_jitter_urad: 20,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hame_lifecycle(
            PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION,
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
            HameDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x7Fu8; 32];
    assert!(matches!(
        HameDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(HameCvEphemerisSyncError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage266_hame_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x91u8; 32];
    let rx_target = [0xA2u8; 32];
    let mut engine = HameCvEphemerisSyncEngine::new(10).with_auth_key(auth_key);

    // Out-of-bounds Doppler compensation accuracy rejected
    let bad_cal = vec![HameEphemerisCalibrationEntry {
        node_id: 1,
        doppler_compensation_accuracy_permille: 500,
        ephemeris_pointing_precision_permille: 950,
        orbital_pass_window_ms: 1500,
    }];
    assert!(matches!(
        engine.initialize_ephemeris_sync_mesh_and_calibration(
            PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(HameCvEphemerisSyncError::DopplerCompensationOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_hame_node(1), make_test_hame_node(2)];
    let bad_tel = vec![
        HameEphemerisTelemetryEntry {
            node_id: 1,
            phase_locked_channel_fidelity_permille: 993,
            carrier_sync_stability_permille: 991,
            residual_phase_jitter_urad: 9999,
        },
        HameEphemerisTelemetryEntry {
            node_id: 2,
            phase_locked_channel_fidelity_permille: 994,
            carrier_sync_stability_permille: 992,
            residual_phase_jitter_urad: 20,
        },
    ];
    let good_tel = vec![
        HameEphemerisTelemetryEntry {
            node_id: 1,
            phase_locked_channel_fidelity_permille: 993,
            carrier_sync_stability_permille: 991,
            residual_phase_jitter_urad: 18,
        },
        HameEphemerisTelemetryEntry {
            node_id: 2,
            phase_locked_channel_fidelity_permille: 994,
            carrier_sync_stability_permille: 992,
            residual_phase_jitter_urad: 20,
        },
    ];

    engine
        .initialize_ephemeris_sync_mesh_and_calibration(
            PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    // Out-of-bounds residual jitter rejected
    assert!(matches!(
        engine.resolve_doppler_telemetry(&bad_tel),
        Err(HameCvEphemerisSyncError::ResidualJitterOutOfBounds { .. })
    ));

    engine
        .resolve_doppler_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    // Epoch regression rejected
    assert!(matches!(
        engine.latch_state(10, 100_000),
        Err(HameCvEphemerisSyncError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    // Monotonic advancement succeeds
    let (desc, _) = engine.latch_state(11, 100_000).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
