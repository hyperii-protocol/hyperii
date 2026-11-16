#![forbid(unsafe_code)]
//! # Stage 232: Trans-Atmospheric Coherent Space-to-Ground Entangled Photon Bell-State Analyzer Integration Tests
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/360/397/463, Stage 232
//! - CONF-214 Attestation Gate

use hyperii_hnx::space_ground_bell_state_analyzer::{
    make_test_absa_node, AbsaBellStateAnalyzerEngine, AbsaBellStateAnalyzerError, AbsaDescriptor,
    AbsaPolarizationCalibrationEntry, AbsaTelemetryEntry, ABSA_BELL_STATE_ANALYZER_MAGIC,
    ABSA_BELL_STATE_ANALYZER_VERSION, ABSA_BELL_STATE_ANALYZER_WIRE_LEN, FLAG_ALL_ABSA_STAGES,
    MAX_ABSA_LATENCY_NS, PROFILE_DEEP_SPACE_LUNAR_GATEWAY_ENTANGLEMENT_ROUTER,
    PROFILE_GEO_FEEDER_INTERSATELLITE_POLARIZATION_MESH,
    PROFILE_GROUND_STATION_TURBULENCE_COMPENSATING_ANALYZER,
    PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER,
};

fn sample_calibration(count: usize) -> Vec<AbsaPolarizationCalibrationEntry> {
    (0..count)
        .map(|i| AbsaPolarizationCalibrationEntry {
            coincidence_channel_id: i as u32 + 1,
            polarization_basis_angle_mrad: 785 + (i as u32) * 20,
            liquid_crystal_retardance_nm: 250 + ((i % 10) as u32) * 2,
            fast_axis_orientation_mrad: 392 + ((i % 8) as u32) * 5,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<AbsaTelemetryEntry> {
    (0..count)
        .map(|i| AbsaTelemetryEntry {
            detector_pair_id: i as u32 + 1,
            bell_fidelity_permille: 970 + ((i % 15) as u32) * 2, // 97.0% to 99.8%
            polarization_contrast_db_scaled_100: 3200 + ((i % 20) as u32) * 20, // 32.00 to 35.80 dB
            two_photon_visibility_permille: 950 + ((i % 10) as u32) * 4, // 95.0% to 98.6%
        })
        .collect()
}

#[test]
fn test_stage232_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER,
        PROFILE_GEO_FEEDER_INTERSATELLITE_POLARIZATION_MESH,
        PROFILE_GROUND_STATION_TURBULENCE_COMPENSATING_ANALYZER,
        PROFILE_DEEP_SPACE_LUNAR_GATEWAY_ENTANGLEMENT_ROUTER,
    ];

    let auth_key = [0x9Du8; 32];
    let tx_master = make_test_absa_node(0x91);
    let rx_target = make_test_absa_node(0x92);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = AbsaBellStateAnalyzerEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_absa_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, ABSA_BELL_STATE_ANALYZER_MAGIC);
        assert_eq!(desc.version, ABSA_BELL_STATE_ANALYZER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_ABSA_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_coincidence_channels_count, 8);
        assert!(desc.mean_bell_state_fidelity_permille >= 800);
        assert!(desc.mean_polarization_contrast_db_scaled_100 >= 1000);
        assert!(desc.mean_two_photon_interference_visibility_permille >= 700);
        assert!(desc.mean_coincidence_window_ps >= 10);
        assert!(desc.mean_tracking_bandwidth_hz >= 1000);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_ABSA_LATENCY_NS);

        assert_eq!(wire.len(), ABSA_BELL_STATE_ANALYZER_WIRE_LEN);

        let decoded =
            AbsaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(decoded.profile_id, desc.profile_id);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}

#[test]
fn test_stage232_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_absa_node(0xA1);
    let rx_target = make_test_absa_node(0xA2);

    let mut engine = AbsaBellStateAnalyzerEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_absa_lifecycle(
            PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER,
            &calibration,
            &telemetry,
            1,
            &tx_master,
            &rx_target,
        )
        .expect("Lifecycle failure");

    let tamper_offsets = [
        0,   // Magic byte 0
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Evaluated coincidence channels count
        16,  // Mean Bell-state fidelity
        20,  // Mean polarization contrast
        24,  // Mean coincidence window
        28,  // Mean two-photon visibility
        32,  // Mean entanglement swap rate
        36,  // Mean tracking bandwidth
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = AbsaDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x22u8; 32];
    let res_wrong_key = AbsaDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(AbsaBellStateAnalyzerError::MacVerificationFailed)
    );
}

#[test]
fn test_stage232_edge_cases_and_monotonicity() {
    let auth_key = [0x66u8; 32];
    let tx_master = make_test_absa_node(0xB1);
    let rx_target = make_test_absa_node(0xB2);

    let mut engine = AbsaBellStateAnalyzerEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_absa_lifecycle(
        PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(AbsaBellStateAnalyzerError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = AbsaBellStateAnalyzerEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_absa_lifecycle(
        PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(
        err_col,
        Err(AbsaBellStateAnalyzerError::EndpointIdentityCollision)
    );

    // Empty calibration entries
    let mut engine_empty = AbsaBellStateAnalyzerEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_polarization_calibration_and_mesh(
        PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty,
        Err(AbsaBellStateAnalyzerError::EmptyCalibrationEntries)
    );
}
