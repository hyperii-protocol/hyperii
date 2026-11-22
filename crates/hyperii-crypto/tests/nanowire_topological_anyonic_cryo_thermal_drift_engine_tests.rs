#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_cryo_thermal_drift_engine::{
    make_test_snar_sensor, SnarCryoThermalDriftEngine, SnarCryoThermalDriftError, SnarDescriptor,
    SnarThermalCalibrationEntry, SnarThermalTelemetryEntry, MAX_SNAR_LATENCY_NS,
    PROFILE_ACTIVE_PHONON_DECOHERENCE_SUPPRESSION, PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION,
    PROFILE_CONTINUOUS_VARIABLE_NOISE_REJECTION, PROFILE_DILUTION_FRIDGE_THERMAL_STABILIZATION,
    SNAR_CRYO_THERMAL_DRIFT_MAGIC, SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN,
};

#[test]
fn integration_stage269_snar_cryo_thermal_drift_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION,
        PROFILE_ACTIVE_PHONON_DECOHERENCE_SUPPRESSION,
        PROFILE_DILUTION_FRIDGE_THERMAL_STABILIZATION,
        PROFILE_CONTINUOUS_VARIABLE_NOISE_REJECTION,
    ];

    let calibration: Vec<SnarThermalCalibrationEntry> =
        (1..=16).map(make_test_snar_sensor).collect();
    let telemetry: Vec<SnarThermalTelemetryEntry> = (1..=16)
        .map(|i| SnarThermalTelemetryEntry {
            sensor_id: i,
            thermal_drift_rate_pico_k_per_s: 150 + (i % 8) * 10,
            decoherence_suppression_permille: 980 + (i % 6) * 3,
            thermal_noise_spectral_density_nano_v: 40 + (i % 10) * 5,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnarCryoThermalDriftEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snar_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 269 lifecycle execution failed");

        assert_eq!(wire.len(), SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAR_CRYO_THERMAL_DRIFT_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_thermal_sensors_count, 16);
        assert!(desc.mean_thermal_drift_rate_pico_k_per_s >= 150);
        assert!(desc.mean_decoherence_suppression_permille >= 980);
        assert!(desc.mean_drift_compensation_gain_permille >= 850);
        assert!(desc.execution_latency_ns <= MAX_SNAR_LATENCY_NS);

        let decoded =
            SnarDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage269_snar_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnarCryoThermalDriftEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnarThermalCalibrationEntry> =
        (1..=12).map(make_test_snar_sensor).collect();
    let telemetry: Vec<SnarThermalTelemetryEntry> = (1..=12)
        .map(|i| SnarThermalTelemetryEntry {
            sensor_id: i,
            thermal_drift_rate_pico_k_per_s: 180,
            decoherence_suppression_permille: 985,
            thermal_noise_spectral_density_nano_v: 50,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snar_lifecycle(
            PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION,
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
            SnarDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnarDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnarCryoThermalDriftError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage269_snar_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnarCryoThermalDriftEngine::new(10).with_auth_key(auth_key);

    // Gain out of bounds rejected
    let bad_cal = vec![SnarThermalCalibrationEntry {
        sensor_id: 1,
        drift_compensation_gain_permille: 500, // < 750
        cryo_stability_window_us: 1000,
        phonon_backaction_damping_permille: 900,
    }];
    assert!(matches!(
        engine.initialize_thermal_drift_and_calibration(
            PROFILE_DILUTION_FRIDGE_THERMAL_STABILIZATION,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(SnarCryoThermalDriftError::CompensationGainOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_snar_sensor(1), make_test_snar_sensor(2)];
    let bad_tel = vec![
        SnarThermalTelemetryEntry {
            sensor_id: 1,
            thermal_drift_rate_pico_k_per_s: 99_999, // > 50_000
            decoherence_suppression_permille: 985,
            thermal_noise_spectral_density_nano_v: 50,
        },
        SnarThermalTelemetryEntry {
            sensor_id: 2,
            thermal_drift_rate_pico_k_per_s: 160,
            decoherence_suppression_permille: 988,
            thermal_noise_spectral_density_nano_v: 55,
        },
    ];
    let good_tel = vec![
        SnarThermalTelemetryEntry {
            sensor_id: 1,
            thermal_drift_rate_pico_k_per_s: 150,
            decoherence_suppression_permille: 985,
            thermal_noise_spectral_density_nano_v: 50,
        },
        SnarThermalTelemetryEntry {
            sensor_id: 2,
            thermal_drift_rate_pico_k_per_s: 160,
            decoherence_suppression_permille: 988,
            thermal_noise_spectral_density_nano_v: 55,
        },
    ];

    engine
        .initialize_thermal_drift_and_calibration(
            PROFILE_DILUTION_FRIDGE_THERMAL_STABILIZATION,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_thermal_telemetry(&bad_tel),
        Err(SnarCryoThermalDriftError::DriftRateOutOfBounds { .. })
    ));

    engine
        .resolve_thermal_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100),
        Err(SnarCryoThermalDriftError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _wire) = engine.latch_state(11, 200).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
