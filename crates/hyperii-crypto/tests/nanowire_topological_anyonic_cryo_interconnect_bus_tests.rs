#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_cryo_interconnect_bus::{
    make_test_snai_node, SnaiCryoInterconnectBusEngine, SnaiCryoInterconnectError, SnaiDescriptor,
    SnaiInterconnectCalibrationEntry, SnaiInterconnectTelemetryEntry, MAX_SNAI_LATENCY_NS,
    PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS, PROFILE_LOW_LOSS_SUPERCONDUCTING_COAX_WAVEGUIDE,
    PROFILE_MODULAR_CHIP_TO_CHIP_ANYONIC_LINK, PROFILE_MULTI_FRIDGE_TELEPORTED_GATE_FABRIC,
    SNAI_CRYO_INTERCONNECT_MAGIC, SNAI_CRYO_INTERCONNECT_WIRE_LEN,
};

#[test]
fn integration_stage265_snai_cryo_interconnect_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS,
        PROFILE_MODULAR_CHIP_TO_CHIP_ANYONIC_LINK,
        PROFILE_LOW_LOSS_SUPERCONDUCTING_COAX_WAVEGUIDE,
        PROFILE_MULTI_FRIDGE_TELEPORTED_GATE_FABRIC,
    ];

    let calibration: Vec<SnaiInterconnectCalibrationEntry> =
        (1..=16).map(make_test_snai_node).collect();
    let telemetry: Vec<SnaiInterconnectTelemetryEntry> = (1..=16)
        .map(|i| SnaiInterconnectTelemetryEntry {
            node_id: i,
            cross_chip_bell_fidelity_permille: 993 + (i % 7),
            interconnect_transfer_efficiency_permille: 945 + (i % 10) * 5,
            entanglement_generation_rate_khz: 520 + (i % 12) * 30,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnaiCryoInterconnectBusEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snai_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 265 lifecycle execution failed");

        assert_eq!(wire.len(), SNAI_CRYO_INTERCONNECT_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAI_CRYO_INTERCONNECT_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_interconnect_nodes_count, 16);
        assert!(desc.mean_cross_chip_bell_fidelity_permille >= 990);
        assert!(desc.mean_interconnect_transfer_efficiency_permille >= 940);
        assert!(desc.mean_cryo_stage_temperature_mk <= 100);
        assert!(desc.execution_latency_ns <= MAX_SNAI_LATENCY_NS);

        let decoded =
            SnaiDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage265_snai_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnaiCryoInterconnectBusEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnaiInterconnectCalibrationEntry> =
        (1..=12).map(make_test_snai_node).collect();
    let telemetry: Vec<SnaiInterconnectTelemetryEntry> = (1..=12)
        .map(|i| SnaiInterconnectTelemetryEntry {
            node_id: i,
            cross_chip_bell_fidelity_permille: 995,
            interconnect_transfer_efficiency_permille: 960,
            entanglement_generation_rate_khz: 600,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snai_lifecycle(
            PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS,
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
            SnaiDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnaiDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnaiCryoInterconnectError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage265_snai_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnaiCryoInterconnectBusEngine::new(10).with_auth_key(auth_key);

    // Out-of-bounds cryogenic temperature (> 100 mK) rejected
    let bad_temp = vec![SnaiInterconnectCalibrationEntry {
        node_id: 1,
        cryo_stage_temperature_mk: 250,
        waveguide_insertion_loss_md_b: 20,
        transduction_bandwidth_mhz: 500,
    }];
    assert!(matches!(
        engine.initialize_interconnect_bus_and_calibration(
            PROFILE_LOW_LOSS_SUPERCONDUCTING_COAX_WAVEGUIDE,
            &bad_temp,
            &tx_master,
            &rx_target,
        ),
        Err(SnaiCryoInterconnectError::CryoTempOutOfBounds { .. })
    ));

    // Out-of-bounds insertion loss (> 500 mdB) rejected
    let bad_loss = vec![SnaiInterconnectCalibrationEntry {
        node_id: 1,
        cryo_stage_temperature_mk: 15,
        waveguide_insertion_loss_md_b: 900,
        transduction_bandwidth_mhz: 500,
    }];
    assert!(matches!(
        engine.initialize_interconnect_bus_and_calibration(
            PROFILE_LOW_LOSS_SUPERCONDUCTING_COAX_WAVEGUIDE,
            &bad_loss,
            &tx_master,
            &rx_target,
        ),
        Err(SnaiCryoInterconnectError::InsertionLossOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_snai_node(1), make_test_snai_node(2)];
    let good_tel = vec![
        SnaiInterconnectTelemetryEntry {
            node_id: 1,
            cross_chip_bell_fidelity_permille: 995,
            interconnect_transfer_efficiency_permille: 970,
            entanglement_generation_rate_khz: 650,
        },
        SnaiInterconnectTelemetryEntry {
            node_id: 2,
            cross_chip_bell_fidelity_permille: 996,
            interconnect_transfer_efficiency_permille: 975,
            entanglement_generation_rate_khz: 700,
        },
    ];

    engine
        .initialize_interconnect_bus_and_calibration(
            PROFILE_LOW_LOSS_SUPERCONDUCTING_COAX_WAVEGUIDE,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");
    engine
        .resolve_interconnect_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    // Epoch regression rejected
    assert!(matches!(
        engine.latch_state(9, 100_000),
        Err(SnaiCryoInterconnectError::NonMonotonicEpoch {
            current: 10,
            attempted: 9
        })
    ));

    // Monotonic advancement succeeds
    let (desc, _) = engine.latch_state(11, 100_000).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
