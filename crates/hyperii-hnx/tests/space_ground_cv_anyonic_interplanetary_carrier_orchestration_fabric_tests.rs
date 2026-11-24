#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_carrier_orchestration_fabric::{
    make_test_hamo_node, HamoCarrierCalibrationEntry, HamoCarrierOrchestrationEngine,
    HamoCarrierOrchestrationError, HamoCarrierTelemetryEntry, HamoDescriptor,
    HAMO_CARRIER_ORCHESTRATION_MAGIC, HAMO_CARRIER_ORCHESTRATION_WIRE_LEN, MAX_HAMO_LATENCY_NS,
    PROFILE_ASTRONOMICAL_UNIT_OPTICAL_FEEDER_MESH,
    PROFILE_DEEP_SPACE_CONTINUOUS_VARIABLE_CARRIER_DIRECTOR,
    PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
    PROFILE_RELATIVISTIC_DOPPLER_WAVEFRONT_SYNCHRONIZATION,
};

#[test]
fn integration_stage278_hamo_carrier_orchestration_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
        PROFILE_RELATIVISTIC_DOPPLER_WAVEFRONT_SYNCHRONIZATION,
        PROFILE_ASTRONOMICAL_UNIT_OPTICAL_FEEDER_MESH,
        PROFILE_DEEP_SPACE_CONTINUOUS_VARIABLE_CARRIER_DIRECTOR,
    ];

    let calibration: Vec<HamoCarrierCalibrationEntry> = (1..=16).map(make_test_hamo_node).collect();
    let telemetry: Vec<HamoCarrierTelemetryEntry> = (1..=16)
        .map(|i| HamoCarrierTelemetryEntry {
            node_id: i,
            optical_flux_photons_per_sec: 50_000_000 + i * 1_000_000,
            wavefront_strehl_ratio_permille: 850 + (i % 12) * 10,
            doppler_phase_residual_urad: 50 + (i % 15) * 5,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HamoCarrierOrchestrationEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hamo_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 278 lifecycle execution failed");

        assert_eq!(wire.len(), HAMO_CARRIER_ORCHESTRATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMO_CARRIER_ORCHESTRATION_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_carrier_nodes_count, 16);
        assert!(desc.mean_wavefront_strehl_ratio_permille >= 850);
        assert!(desc.execution_latency_ns <= MAX_HAMO_LATENCY_NS);

        let decoded =
            HamoDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage278_hamo_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let calibration: Vec<HamoCarrierCalibrationEntry> = (1..=16).map(make_test_hamo_node).collect();
    let telemetry: Vec<HamoCarrierTelemetryEntry> = (1..=16)
        .map(|i| HamoCarrierTelemetryEntry {
            node_id: i,
            optical_flux_photons_per_sec: 50_000_000 + i * 1_000_000,
            wavefront_strehl_ratio_permille: 850 + (i % 12) * 10,
            doppler_phase_residual_urad: 50 + (i % 15) * 5,
        })
        .collect();

    let mut engine = HamoCarrierOrchestrationEngine::new(0).with_auth_key(auth_key);
    let (_desc, wire) = engine
        .execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Baseline execution failed");

    // 16 distinct tamper points across the 240-byte wire layout
    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Node count
        16,  // Mean optical flux
        20,  // Strehl ratio
        24,  // Doppler residual
        40,  // Latency ns
        48,  // Master HGEI
        80,  // Target HGEI
        112, // Merkle root
        144, // Telemetry digest
        208, // MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = HamoDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} was unexpectedly accepted!",
            offset
        );
    }
}

#[test]
fn integration_stage278_hamo_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamoCarrierOrchestrationEngine::new(1).with_auth_key(auth_key);

    // Empty calibration list rejected
    let empty_cal: Vec<HamoCarrierCalibrationEntry> = vec![];
    let valid_tel: Vec<HamoCarrierTelemetryEntry> = vec![HamoCarrierTelemetryEntry {
        node_id: 1,
        optical_flux_photons_per_sec: 50_000_000,
        wavefront_strehl_ratio_permille: 900,
        doppler_phase_residual_urad: 50,
    }];
    assert!(matches!(
        engine.execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &empty_cal,
            &valid_tel,
            &tx_master,
            &rx_target,
            1
        ),
        Err(HamoCarrierOrchestrationError::NodeCountOutOfBounds { count: 0 })
    ));

    // Mismatched telemetry count rejected
    let valid_cal: Vec<HamoCarrierCalibrationEntry> = (1..=4).map(make_test_hamo_node).collect();
    let mismatched_tel: Vec<HamoCarrierTelemetryEntry> = (1..=3)
        .map(|i| HamoCarrierTelemetryEntry {
            node_id: i,
            optical_flux_photons_per_sec: 50_000_000,
            wavefront_strehl_ratio_permille: 900,
            doppler_phase_residual_urad: 50,
        })
        .collect();
    assert!(matches!(
        engine.execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &valid_cal,
            &mismatched_tel,
            &tx_master,
            &rx_target,
            1
        ),
        Err(HamoCarrierOrchestrationError::NodeCountOutOfBounds { count: 3 })
    ));

    // Identical endpoint HGEIs rejected
    assert!(matches!(
        engine.execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &valid_cal,
            &(1..=4)
                .map(|i| HamoCarrierTelemetryEntry {
                    node_id: i,
                    optical_flux_photons_per_sec: 50_000_000,
                    wavefront_strehl_ratio_permille: 900,
                    doppler_phase_residual_urad: 50,
                })
                .collect::<Vec<_>>(),
            &tx_master,
            &tx_master,
            1
        ),
        Err(HamoCarrierOrchestrationError::IdenticalEndpointIdentities)
    ));

    // Monotonic epoch progression:
    let valid_tel4: Vec<HamoCarrierTelemetryEntry> = (1..=4)
        .map(|i| HamoCarrierTelemetryEntry {
            node_id: i,
            optical_flux_photons_per_sec: 50_000_000,
            wavefront_strehl_ratio_permille: 900,
            doppler_phase_residual_urad: 50,
        })
        .collect();

    let (_d1, _w1) = engine
        .execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &valid_cal,
            &valid_tel4,
            &tx_master,
            &rx_target,
            10,
        )
        .expect("Epoch 10 execution failed");

    // Regression epoch (5 <= 10) rejected
    assert!(matches!(
        engine.execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &valid_cal,
            &valid_tel4,
            &tx_master,
            &rx_target,
            5
        ),
        Err(HamoCarrierOrchestrationError::NonMonotonicEpoch {
            current: 10,
            attempted: 5
        })
    ));

    // Equal epoch (10 <= 10) rejected
    assert!(matches!(
        engine.execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &valid_cal,
            &valid_tel4,
            &tx_master,
            &rx_target,
            10
        ),
        Err(HamoCarrierOrchestrationError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    // Advancing epoch (11 > 10) succeeds
    assert!(engine
        .execute_full_hamo_lifecycle(
            PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            &valid_cal,
            &valid_tel4,
            &tx_master,
            &rx_target,
            11
        )
        .is_ok());
}
