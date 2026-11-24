#![forbid(unsafe_code)]

//! Stage 294: HAMJ Integration & Conformance Tests (CONF-276)

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_optical_crosslink_pat_fabric::*;

#[test]
fn integration_stage294_hamj_crosslink_pat_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamjPatMeshEngine::new(0).with_auth_key(auth_key);

    let mut calibration = Vec::with_capacity(16);
    let mut telemetry = Vec::with_capacity(16);

    for i in 1..=16 {
        calibration.push(HamjCrosslinkCalibrationEntry {
            node_id: i,
            intersatellite_distance_km: 1_000 + i * 500,
            optical_flux_photons_per_sec: 10_000_000 + i * 1_000_000,
            acquisition_time_us: 100 + i * 10,
        });
        telemetry.push(HamjPatTelemetryEntry {
            node_id: i,
            pat_fidelity_permille: 950 + (i % 40),
            tracking_accuracy_nurad: 200 + i * 10,
            pointing_jitter_nurad: 50 + i * 5,
        });
    }

    let (desc, wire) = engine
        .execute_full_hamj_lifecycle(
            PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Stage 294 HAMJ full lifecycle execution must succeed");

    assert_eq!(wire.len(), HAMJ_CROSSLINK_PAT_WIRE_LEN);
    assert_eq!(desc.magic, HAMJ_CROSSLINK_PAT_MAGIC);
    assert_eq!(desc.version, HAMJ_WIRE_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_HAMJ_STAGES);
    assert_eq!(
        desc.profile_id,
        PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT
    );
    assert_eq!(desc.epoch, 1);
    assert_eq!(desc.evaluated_nodes_count, 16);
    assert!(desc.mean_pat_fidelity_permille >= 900);
    assert!(desc.mean_tracking_accuracy_nurad >= 1);
    assert!(desc.execution_latency_ns <= MAX_HAMJ_LATENCY_NS);

    let decoded = HamjDescriptor::from_wire_bytes(&wire, &auth_key)
        .expect("Decoded descriptor must match wire bytes");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage294_hamj_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamjPatMeshEngine::new(10).with_auth_key(auth_key);

    let calibration = vec![make_test_hamj_node(1)];
    let telemetry = vec![HamjPatTelemetryEntry {
        node_id: 1,
        pat_fidelity_permille: 960,
        tracking_accuracy_nurad: 180,
        pointing_jitter_nurad: 40,
    }];

    // Attempt epoch regression to 10
    let res = engine.execute_full_hamj_lifecycle(
        PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(matches!(
        res,
        Err(HamjPatError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));
}

#[test]
fn integration_stage294_hamj_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let mut engine = HamjPatMeshEngine::new(0).with_auth_key(auth_key);

    let calibration = vec![make_test_hamj_node(1), make_test_hamj_node(2)];
    let telemetry = vec![
        HamjPatTelemetryEntry {
            node_id: 1,
            pat_fidelity_permille: 955,
            tracking_accuracy_nurad: 220,
            pointing_jitter_nurad: 60,
        },
        HamjPatTelemetryEntry {
            node_id: 2,
            pat_fidelity_permille: 970,
            tracking_accuracy_nurad: 190,
            pointing_jitter_nurad: 45,
        },
    ];

    let (_desc, wire) = engine
        .execute_full_hamj_lifecycle(
            PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT,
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
        let res = HamjDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}
