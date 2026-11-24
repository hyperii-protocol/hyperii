#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_adaptive_wavefront_synthesizer_fabric::{
    make_test_hama_node, HamaConstellationCalibrationEntry, HamaDescriptor, HamaSynthesisEngine,
    HamaSynthesisError, HamaSynthesisTelemetryEntry, HAMA_SYNTHESIS_MAGIC, HAMA_SYNTHESIS_WIRE_LEN,
    MAX_HAMA_LATENCY_NS, PROFILE_CONSTELLATION_COHERENT_BEAM_PHASING,
    PROFILE_DEEP_SPACE_DYNAMIC_ORBITAL_DRIFT_COMPENSATION,
    PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER,
    PROFILE_MULTI_COLLECTOR_APERTURE_SYNTHESIS_DIRECTOR,
};

#[test]
fn integration_stage280_hama_wavefront_synthesis_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER,
        PROFILE_CONSTELLATION_COHERENT_BEAM_PHASING,
        PROFILE_DEEP_SPACE_DYNAMIC_ORBITAL_DRIFT_COMPENSATION,
        PROFILE_MULTI_COLLECTOR_APERTURE_SYNTHESIS_DIRECTOR,
    ];

    let calibration: Vec<HamaConstellationCalibrationEntry> =
        (1..=16).map(make_test_hama_node).collect();
    let telemetry: Vec<HamaSynthesisTelemetryEntry> = (1..=16)
        .map(|i| HamaSynthesisTelemetryEntry {
            node_id: i,
            synthesis_flux_photons_per_sec: 50_000_000 + i * 1_000_000,
            synthesis_strehl_ratio_permille: 850 + (i % 12) * 10,
            wavefront_piston_error_picoseconds: 20 + (i % 15) * 5,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HamaSynthesisEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hama_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 280 lifecycle execution failed");

        assert_eq!(wire.len(), HAMA_SYNTHESIS_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMA_SYNTHESIS_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_constellation_nodes_count, 16);
        assert!(desc.mean_synthesis_strehl_ratio_permille >= 850);
        assert!(desc.execution_latency_ns <= MAX_HAMA_LATENCY_NS);

        let decoded =
            HamaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage280_hama_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let calibration: Vec<HamaConstellationCalibrationEntry> =
        (1..=16).map(make_test_hama_node).collect();
    let telemetry: Vec<HamaSynthesisTelemetryEntry> = (1..=16)
        .map(|i| HamaSynthesisTelemetryEntry {
            node_id: i,
            synthesis_flux_photons_per_sec: 50_000_000 + i * 1_000_000,
            synthesis_strehl_ratio_permille: 850 + (i % 12) * 10,
            wavefront_piston_error_picoseconds: 20 + (i % 15) * 5,
        })
        .collect();

    let mut engine = HamaSynthesisEngine::new(0).with_auth_key(auth_key);
    let (_desc, wire) = engine
        .execute_full_hama_lifecycle(
            PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Baseline execution failed");

    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Node count
        16,  // Mean flux
        20,  // Mean Strehl ratio
        24,  // Mean piston error
        40,  // Latency ns
        48,  // Master HGEI
        80,  // Target HGEI
        112, // Merkle root
        144, // Telemetry digest
        208, // MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        assert!(
            HamaDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage280_hama_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamaSynthesisEngine::new(50).with_auth_key(auth_key);
    let calibration: Vec<HamaConstellationCalibrationEntry> =
        (1..=8).map(make_test_hama_node).collect();
    let telemetry: Vec<HamaSynthesisTelemetryEntry> = (1..=8)
        .map(|i| HamaSynthesisTelemetryEntry {
            node_id: i,
            synthesis_flux_photons_per_sec: 60_000_000,
            synthesis_strehl_ratio_permille: 880,
            wavefront_piston_error_picoseconds: 25,
        })
        .collect();

    let res_reg = engine.execute_full_hama_lifecycle(
        PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        50,
    );
    assert_eq!(
        res_reg.unwrap_err(),
        HamaSynthesisError::NonMonotonicEpoch {
            current: 50,
            attempted: 50
        }
    );

    let res_ok = engine.execute_full_hama_lifecycle(
        PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        51,
    );
    assert!(res_ok.is_ok());
}
