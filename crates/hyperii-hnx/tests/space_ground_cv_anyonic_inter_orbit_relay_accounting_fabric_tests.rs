#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_inter_orbit_relay_accounting_fabric::{
    make_test_hamr_node, HamrCvInterOrbitRelayAccountingEngine, HamrCvInterOrbitRelayError,
    HamrDescriptor, HamrRelayCalibrationEntry, HamrRelayTelemetryEntry,
    HAMR_INTER_ORBIT_RELAY_MAGIC, HAMR_INTER_ORBIT_RELAY_WIRE_LEN, MAX_HAMR_LATENCY_NS,
    PROFILE_CROSSLINK_DOPPLER_ROUTING_COORDINATION,
    PROFILE_ENTANGLEMENT_ACCOUNTING_CREDIT_SETTLEMENT,
    PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY, PROFILE_SPACE_GROUND_SECURE_RELAY_FINALITY,
};

#[test]
fn integration_stage270_hamr_inter_orbit_relay_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY,
        PROFILE_ENTANGLEMENT_ACCOUNTING_CREDIT_SETTLEMENT,
        PROFILE_CROSSLINK_DOPPLER_ROUTING_COORDINATION,
        PROFILE_SPACE_GROUND_SECURE_RELAY_FINALITY,
    ];

    let calibration: Vec<HamrRelayCalibrationEntry> = (1..=16).map(make_test_hamr_node).collect();
    let telemetry: Vec<HamrRelayTelemetryEntry> = (1..=16)
        .map(|i| HamrRelayTelemetryEntry {
            node_id: i,
            inter_orbit_relay_fidelity_permille: 982 + (i % 6) * 2,
            entanglement_accounting_balance_kunits: 4500 + (i % 15) * 300,
            settlement_finality_score_permille: 955 + (i % 8) * 4,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine =
            HamrCvInterOrbitRelayAccountingEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hamr_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 270 lifecycle execution failed");

        assert_eq!(wire.len(), HAMR_INTER_ORBIT_RELAY_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMR_INTER_ORBIT_RELAY_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_inter_orbit_nodes_count, 16);
        assert!(desc.mean_inter_orbit_relay_fidelity_permille >= 980);
        assert!(desc.mean_entanglement_accounting_balance_kunits >= 4500);
        assert!(desc.mean_settlement_finality_score_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_HAMR_LATENCY_NS);

        let decoded =
            HamrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage270_hamr_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HamrCvInterOrbitRelayAccountingEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<HamrRelayCalibrationEntry> = (1..=12).map(make_test_hamr_node).collect();
    let telemetry: Vec<HamrRelayTelemetryEntry> = (1..=12)
        .map(|i| HamrRelayTelemetryEntry {
            node_id: i,
            inter_orbit_relay_fidelity_permille: 985,
            entanglement_accounting_balance_kunits: 5000,
            settlement_finality_score_permille: 960,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hamr_lifecycle(
            PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY,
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
            HamrDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        HamrDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(HamrCvInterOrbitRelayError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage270_hamr_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = HamrCvInterOrbitRelayAccountingEngine::new(10).with_auth_key(auth_key);

    // Availability out of bounds rejected
    let bad_cal = vec![HamrRelayCalibrationEntry {
        node_id: 1,
        relay_link_availability_permille: 700, // < 800
        inter_satellite_tracking_precision_urad: 200,
        key_routing_capacity_kpps: 2000,
    }];
    assert!(matches!(
        engine.initialize_relay_mesh_and_calibration(
            PROFILE_CROSSLINK_DOPPLER_ROUTING_COORDINATION,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(HamrCvInterOrbitRelayError::RelayAvailabilityOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_hamr_node(1), make_test_hamr_node(2)];
    let bad_tel = vec![
        HamrRelayTelemetryEntry {
            node_id: 1,
            inter_orbit_relay_fidelity_permille: 985,
            entanglement_accounting_balance_kunits: 2_000_000, // > 1_000_000
            settlement_finality_score_permille: 960,
        },
        HamrRelayTelemetryEntry {
            node_id: 2,
            inter_orbit_relay_fidelity_permille: 988,
            entanglement_accounting_balance_kunits: 5500,
            settlement_finality_score_permille: 965,
        },
    ];
    let good_tel = vec![
        HamrRelayTelemetryEntry {
            node_id: 1,
            inter_orbit_relay_fidelity_permille: 985,
            entanglement_accounting_balance_kunits: 5000,
            settlement_finality_score_permille: 960,
        },
        HamrRelayTelemetryEntry {
            node_id: 2,
            inter_orbit_relay_fidelity_permille: 988,
            entanglement_accounting_balance_kunits: 5500,
            settlement_finality_score_permille: 965,
        },
    ];

    engine
        .initialize_relay_mesh_and_calibration(
            PROFILE_CROSSLINK_DOPPLER_ROUTING_COORDINATION,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_relay_telemetry(&bad_tel),
        Err(HamrCvInterOrbitRelayError::AccountingBalanceOutOfBounds { .. })
    ));

    engine
        .resolve_relay_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100),
        Err(HamrCvInterOrbitRelayError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _wire) = engine.latch_state(11, 200).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
