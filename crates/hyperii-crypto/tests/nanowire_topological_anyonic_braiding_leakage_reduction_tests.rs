#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_braiding_leakage_reduction::{
    make_test_snbl_node, SnblBraidingLeakageEngine, SnblBraidingLeakageError, SnblCalibrationEntry,
    SnblDescriptor, SnblTelemetryEntry, MAX_SNBL_LATENCY_NS,
    PROFILE_MAJORANA_ZERO_MODE_LEAKAGE_SUPPRESSION, PROFILE_QUASIPARTICLE_POISONING_MITIGATION,
    PROFILE_REAL_TIME_COHERENCE_TRACKING_MESH, PROFILE_TOPOLOGICAL_CHARGE_PARITY_PRESERVATION,
    SNBL_BRAIDING_LEAKAGE_MAGIC, SNBL_BRAIDING_LEAKAGE_WIRE_LEN,
};

#[test]
fn integration_stage277_snbl_leakage_reduction_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_MAJORANA_ZERO_MODE_LEAKAGE_SUPPRESSION,
        PROFILE_QUASIPARTICLE_POISONING_MITIGATION,
        PROFILE_TOPOLOGICAL_CHARGE_PARITY_PRESERVATION,
        PROFILE_REAL_TIME_COHERENCE_TRACKING_MESH,
    ];

    let calibration: Vec<SnblCalibrationEntry> = (1..=16).map(make_test_snbl_node).collect();
    let telemetry: Vec<SnblTelemetryEntry> = (1..=16)
        .map(|i| SnblTelemetryEntry {
            node_id: i,
            coherence_preservation_permille: 940 + (i % 10) * 5,
            braiding_fidelity_permille: 950 + (i % 8) * 5,
            quasiparticle_recombination_rate_khz: 150 + (i % 12) * 10,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnblBraidingLeakageEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snbl_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 277 lifecycle execution failed");

        assert_eq!(wire.len(), SNBL_BRAIDING_LEAKAGE_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNBL_BRAIDING_LEAKAGE_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_braid_nodes_count, 16);
        assert!(desc.mean_coherence_preservation_permille >= 940);
        assert!(desc.mean_braiding_fidelity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_SNBL_LATENCY_NS);

        let decoded =
            SnblDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage277_snbl_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnblBraidingLeakageEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnblCalibrationEntry> = (1..=12).map(make_test_snbl_node).collect();
    let telemetry: Vec<SnblTelemetryEntry> = (1..=12)
        .map(|i| SnblTelemetryEntry {
            node_id: i,
            coherence_preservation_permille: 960,
            braiding_fidelity_permille: 970,
            quasiparticle_recombination_rate_khz: 220,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snbl_lifecycle(
            PROFILE_MAJORANA_ZERO_MODE_LEAKAGE_SUPPRESSION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle failed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        assert!(
            SnblDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnblDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnblBraidingLeakageError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage277_snbl_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnblBraidingLeakageEngine::new(10).with_auth_key(auth_key);

    // Leakage suppression out of bounds rejected (< 30 dB)
    let bad_cal = vec![SnblCalibrationEntry {
        node_id: 1,
        leakage_suppression_db: 20, // < 30 dB
        quasiparticle_poisoning_rate_hz: 100,
        charge_parity_lifetime_ms: 5000,
    }];
    assert!(matches!(
        engine.initialize_leakage_mesh_and_calibration(
            PROFILE_TOPOLOGICAL_CHARGE_PARITY_PRESERVATION,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(SnblBraidingLeakageError::LeakageSuppressionOutOfBounds { .. })
    ));

    // Valid calibration
    let good_cal = vec![make_test_snbl_node(1)];
    engine
        .initialize_leakage_mesh_and_calibration(
            PROFILE_TOPOLOGICAL_CHARGE_PARITY_PRESERVATION,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .unwrap();

    // Telemetry coherence preservation out of bounds (< 920 permille)
    let bad_tel = vec![SnblTelemetryEntry {
        node_id: 1,
        coherence_preservation_permille: 900, // < 920 permille
        braiding_fidelity_permille: 950,
        quasiparticle_recombination_rate_khz: 100,
    }];
    assert!(matches!(
        engine.resolve_coherence_telemetry(&bad_tel),
        Err(SnblBraidingLeakageError::CoherencePreservationOutOfBounds { .. })
    ));

    // Valid telemetry
    let good_tel = vec![SnblTelemetryEntry {
        node_id: 1,
        coherence_preservation_permille: 950,
        braiding_fidelity_permille: 950,
        quasiparticle_recombination_rate_khz: 100,
    }];
    engine.resolve_coherence_telemetry(&good_tel).unwrap();

    // Epoch regression rejected (10 <= 10)
    assert!(matches!(
        engine.latch_state(10, 500),
        Err(SnblBraidingLeakageError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    // Valid progression
    let (desc, wire) = engine.latch_state(11, 200).unwrap();
    assert_eq!(desc.epoch, 11);
    assert_eq!(wire.len(), SNBL_BRAIDING_LEAKAGE_WIRE_LEN);
}
