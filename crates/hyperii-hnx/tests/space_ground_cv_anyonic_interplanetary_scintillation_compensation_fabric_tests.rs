#![forbid(unsafe_code)]

//! Stage 296: HAMK Integration & Conformance Tests (CONF-278)

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_scintillation_compensation_fabric::*;

#[test]
fn integration_stage296_hamk_scintillation_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamkScintillationEngine::new(0).with_auth_key(auth_key);

    let mut calibration = Vec::with_capacity(16);
    let mut telemetry = Vec::with_capacity(16);

    for i in 1..=16 {
        calibration.push(HamkScintillationCalibrationEntry {
            node_id: i,
            r0_fried_parameter_cm: 10 + (i % 40),
            optical_carrier_wavelength_nm: 1064 + (i % 10) * 50,
            zenith_angle_mrad: 200 + (i % 20) * 30,
        });
        telemetry.push(HamkPhaseScreenTelemetryEntry {
            node_id: i,
            scintillation_fidelity_permille: 950 + (i % 40),
            scintillation_suppression_db: 25 + (i % 30),
            heterodyne_snr_margin_db: 15 + (i % 25),
        });
    }

    let (desc, wire) = engine
        .execute_full_hamk_lifecycle(
            PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Stage 296 HAMK full lifecycle execution must succeed");

    assert_eq!(wire.len(), HAMK_SCINTILLATION_WIRE_LEN);
    assert_eq!(desc.magic, HAMK_SCINTILLATION_MAGIC);
    assert_eq!(desc.version, HAMK_WIRE_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_HAMK_STAGES);
    assert_eq!(
        desc.profile_id,
        PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION
    );
    assert_eq!(desc.epoch, 1);
    assert_eq!(desc.evaluated_nodes_count, 16);
    assert!(desc.mean_scintillation_fidelity_permille >= 900);
    assert!(desc.mean_scintillation_suppression_db >= 10);
    assert!(desc.execution_latency_ns <= MAX_HAMK_LATENCY_NS);

    let decoded = HamkDescriptor::from_wire_bytes(&wire, &auth_key)
        .expect("Decoded descriptor must match wire bytes");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage296_hamk_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamkScintillationEngine::new(10).with_auth_key(auth_key);

    let calibration = vec![make_test_hamk_node(1)];
    let telemetry = vec![HamkPhaseScreenTelemetryEntry {
        node_id: 1,
        scintillation_fidelity_permille: 960,
        scintillation_suppression_db: 35,
        heterodyne_snr_margin_db: 20,
    }];

    // Attempt epoch regression to 10
    let res = engine.execute_full_hamk_lifecycle(
        PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(matches!(
        res,
        Err(HamkScintillationError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));
}

#[test]
fn integration_stage296_hamk_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let mut engine = HamkScintillationEngine::new(0).with_auth_key(auth_key);

    let calibration = vec![make_test_hamk_node(1), make_test_hamk_node(2)];
    let telemetry = vec![
        HamkPhaseScreenTelemetryEntry {
            node_id: 1,
            scintillation_fidelity_permille: 955,
            scintillation_suppression_db: 30,
            heterodyne_snr_margin_db: 22,
        },
        HamkPhaseScreenTelemetryEntry {
            node_id: 2,
            scintillation_fidelity_permille: 965,
            scintillation_suppression_db: 38,
            heterodyne_snr_margin_db: 26,
        },
    ];

    let (_desc, wire) = engine
        .execute_full_hamk_lifecycle(
            PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Execution must succeed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;
        let res = HamkDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}
