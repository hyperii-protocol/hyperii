#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_zero_noise_parafermion_braiding::{
    make_test_snaz_node, SnazDescriptor, SnazParafermionBraidingEngine,
    SnazParafermionBraidingError, SnazParafermionCalibrationEntry, SnazParafermionTelemetryEntry,
    MAX_SNAZ_LATENCY_NS, PROFILE_FAULT_TOLERANT_NON_ABELIAN_PARAFERMION_MESH,
    PROFILE_FRACTIONAL_PARAFERMION_ZERO_MODE_BRAIDING,
    PROFILE_RESONANT_FRACTIONAL_PHASE_GATE_SYNTHESIS, PROFILE_TOPOLOGICAL_CHARGE_PARITY_PROTECTION,
    SNAZ_PARAFERMION_BRAIDING_MAGIC, SNAZ_PARAFERMION_BRAIDING_WIRE_LEN,
};

#[test]
fn integration_stage273_snaz_parafermion_braiding_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_FRACTIONAL_PARAFERMION_ZERO_MODE_BRAIDING,
        PROFILE_RESONANT_FRACTIONAL_PHASE_GATE_SYNTHESIS,
        PROFILE_TOPOLOGICAL_CHARGE_PARITY_PROTECTION,
        PROFILE_FAULT_TOLERANT_NON_ABELIAN_PARAFERMION_MESH,
    ];

    let calibration: Vec<SnazParafermionCalibrationEntry> =
        (1..=16).map(make_test_snaz_node).collect();
    let telemetry: Vec<SnazParafermionTelemetryEntry> = (1..=16)
        .map(|i| SnazParafermionTelemetryEntry {
            node_id: i,
            parafermion_zero_mode_fidelity_permille: 960 + (i % 6) * 4,
            braiding_phase_coherence_urad: 150 + (i % 15) * 10,
            charge_parity_protection_db: 60 + (i % 8) * 3,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnazParafermionBraidingEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snaz_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 273 lifecycle execution failed");

        assert_eq!(wire.len(), SNAZ_PARAFERMION_BRAIDING_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAZ_PARAFERMION_BRAIDING_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_parafermion_nodes_count, 16);
        assert!(desc.mean_parafermion_zero_mode_fidelity_permille >= 960);
        assert!(desc.mean_charge_parity_protection_db >= 60);
        assert!(desc.execution_latency_ns <= MAX_SNAZ_LATENCY_NS);

        let decoded =
            SnazDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage273_snaz_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnazParafermionBraidingEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnazParafermionCalibrationEntry> =
        (1..=12).map(make_test_snaz_node).collect();
    let telemetry: Vec<SnazParafermionTelemetryEntry> = (1..=12)
        .map(|i| SnazParafermionTelemetryEntry {
            node_id: i,
            parafermion_zero_mode_fidelity_permille: 975,
            braiding_phase_coherence_urad: 200,
            charge_parity_protection_db: 70,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snaz_lifecycle(
            PROFILE_FRACTIONAL_PARAFERMION_ZERO_MODE_BRAIDING,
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
            SnazDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnazDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnazParafermionBraidingError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage273_snaz_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnazParafermionBraidingEngine::new(10).with_auth_key(auth_key);

    // Fractional mode order out of bounds rejected (< 3)
    let bad_cal = vec![SnazParafermionCalibrationEntry {
        node_id: 1,
        fractional_mode_order: 2, // < 3
        resonant_braiding_frequency_khz: 1000,
        topological_energy_gap_uev: 500,
    }];
    assert!(matches!(
        engine.initialize_parafermion_braiding_and_calibration(
            PROFILE_TOPOLOGICAL_CHARGE_PARITY_PROTECTION,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(SnazParafermionBraidingError::FractionalModeOrderOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_snaz_node(1), make_test_snaz_node(2)];
    let bad_tel = vec![
        SnazParafermionTelemetryEntry {
            node_id: 1,
            parafermion_zero_mode_fidelity_permille: 700, // < 900
            braiding_phase_coherence_urad: 150,
            charge_parity_protection_db: 65,
        },
        SnazParafermionTelemetryEntry {
            node_id: 2,
            parafermion_zero_mode_fidelity_permille: 960,
            braiding_phase_coherence_urad: 160,
            charge_parity_protection_db: 70,
        },
    ];
    let good_tel = vec![
        SnazParafermionTelemetryEntry {
            node_id: 1,
            parafermion_zero_mode_fidelity_permille: 955,
            braiding_phase_coherence_urad: 150,
            charge_parity_protection_db: 65,
        },
        SnazParafermionTelemetryEntry {
            node_id: 2,
            parafermion_zero_mode_fidelity_permille: 960,
            braiding_phase_coherence_urad: 160,
            charge_parity_protection_db: 70,
        },
    ];

    engine
        .initialize_parafermion_braiding_and_calibration(
            PROFILE_TOPOLOGICAL_CHARGE_PARITY_PROTECTION,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_parafermion_telemetry(&bad_tel),
        Err(SnazParafermionBraidingError::ZeroModeFidelityOutOfBounds { .. })
    ));

    engine
        .resolve_parafermion_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(10, 100),
        Err(SnazParafermionBraidingError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    let (desc, _wire) = engine.latch_state(11, 200).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
