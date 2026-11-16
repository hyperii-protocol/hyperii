#![forbid(unsafe_code)]
//! # Stage 228: Space-to-Ground Decoy-State QKD Integration Tests
//!
//! Normative References:
//! - ADR-001/005/011/309/311/360/397/459, Stage 228
//! - CONF-210 Attestation Gate

use hyperii_hnx::space_ground_decoy_state_qkd::{
    make_test_aqkd_node, AqkdDecoyStateQkdEngine, AqkdDecoyStateQkdError, AqkdDecoyTelemetryEntry,
    AqkdDescriptor, AqkdTransceiverCalibrationEntry, FLAG_ALL_AQKD_STAGES, MAX_AQKD_LATENCY_NS,
    PROFILE_GEO_TO_GROUND_CONTINUOUS_TURBULENCE_QKD,
    PROFILE_INTER_SATELLITE_COHERENT_QUANTUM_KEY_MESH, PROFILE_LEO_TO_GROUND_DECOY_STATE_BB84,
    PROFILE_SPACE_GROUND_DAYLIGHT_SPECTRAL_FILTERED_QKD,
};

fn sample_calibration(count: usize) -> Vec<AqkdTransceiverCalibrationEntry> {
    (0..count)
        .map(|i| AqkdTransceiverCalibrationEntry {
            channel_id: i as u32 + 1,
            mean_photon_number_signal_milli: 450 + (i as u32) * 10,
            mean_photon_number_decoy_milli: 90 + (i as u32) * 5,
            detector_dark_count_rate_hz: 20 + (i as u32) % 15,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<AqkdDecoyTelemetryEntry> {
    (0..count)
        .map(|i| AqkdDecoyTelemetryEntry {
            epoch_bin_id: i as u32 + 1,
            signal_gain_scaled_1e4: 800 + (i as u32) * 20,
            decoy_gain_scaled_1e4: 200 + (i as u32) * 5,
            quantum_bit_error_rate_ppb: 10_000 + ((i % 15) as u32) * 200,
        })
        .collect()
}

#[test]
fn test_stage228_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_TO_GROUND_DECOY_STATE_BB84,
        PROFILE_GEO_TO_GROUND_CONTINUOUS_TURBULENCE_QKD,
        PROFILE_INTER_SATELLITE_COHERENT_QUANTUM_KEY_MESH,
        PROFILE_SPACE_GROUND_DAYLIGHT_SPECTRAL_FILTERED_QKD,
    ];

    let auth_key = [0x6Cu8; 32];
    let tx_master = make_test_aqkd_node(0x41);
    let rx_target = make_test_aqkd_node(0x42);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = AqkdDecoyStateQkdEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_aqkd_lifecycle(
                profile,
                &calibration,
                &telemetry,
                idx as u32 + 1,
                &tx_master,
                &rx_target,
            )
            .expect("Lifecycle across all profiles must succeed");

        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, idx as u32 + 1);
        assert_eq!(desc.flags, FLAG_ALL_AQKD_STAGES);
        assert_eq!(desc.evaluated_optical_channels_count, 8);
        assert!(desc.asymptotic_secret_key_rate_kbps >= 1);
        assert!(desc.mean_quantum_bit_error_rate_ppb <= 110_000);
        assert!(desc.mean_single_photon_yield_scaled_1e4 >= 1);
        assert!(desc.mean_polarization_extinction_db_scaled >= 100);
        assert!(desc.mean_transmittance_efficiency_permille >= 10);
        assert!(desc.execution_latency_ns <= MAX_AQKD_LATENCY_NS);

        let decoded =
            AqkdDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn test_stage228_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = AqkdDecoyStateQkdEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);
    let tx_master = make_test_aqkd_node(0x51);
    let rx_target = make_test_aqkd_node(0x52);

    let (_, wire) = engine
        .execute_full_aqkd_lifecycle(
            PROFILE_LEO_TO_GROUND_DECOY_STATE_BB84,
            &calibration,
            &telemetry,
            1,
            &tx_master,
            &rx_target,
        )
        .expect("Valid lifecycle");

    // Point 1: Wrong magic byte 0
    let mut t1 = wire;
    t1[0] ^= 0xFF;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t1, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidMagic { .. })
    ));

    // Point 2: Wrong magic byte 1
    let mut t2 = wire;
    t2[1] ^= 0x01;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t2, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidMagic { .. })
    ));

    // Point 3: Wrong magic byte 2
    let mut t3 = wire;
    t3[2] ^= 0x02;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t3, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidMagic { .. })
    ));

    // Point 4: Wrong magic byte 3
    let mut t4 = wire;
    t4[3] ^= 0x03;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t4, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidMagic { .. })
    ));

    // Point 5: Wrong version
    let mut t5 = wire;
    t5[4] = 99;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t5, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidVersion { .. })
    ));

    // Point 6: Truncated wire length
    let t6 = &wire[..239];
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(t6, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidWireLength { .. })
    ));

    // Point 7: Extended wire length
    let mut t7 = wire.to_vec();
    t7.push(0x00);
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t7, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidWireLength { .. })
    ));

    // Point 8: Invalid profile id
    let mut t8 = wire;
    t8[6] = 99;
    t8[7] = 0;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t8, &auth_key),
        Err(AqkdDecoyStateQkdError::InvalidProfileId { .. })
    ));

    // Point 9: Tampered evaluated optical channels count (0)
    let mut t9 = wire;
    t9[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t9, &auth_key),
        Err(AqkdDecoyStateQkdError::OpticalChannelsOutOfBounds { .. })
    ));

    // Point 10: Tampered epoch byte
    let mut t10 = wire;
    t10[8] ^= 0x01;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t10, &auth_key),
        Err(AqkdDecoyStateQkdError::MacVerificationFailed)
    ));

    // Point 11: Tampered Merkle root
    let mut t11 = wire;
    t11[115] ^= 0xAA;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t11, &auth_key),
        Err(AqkdDecoyStateQkdError::MacVerificationFailed)
    ));

    // Point 12: Tampered telemetry digest
    let mut t12 = wire;
    t12[150] ^= 0x55;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t12, &auth_key),
        Err(AqkdDecoyStateQkdError::MacVerificationFailed)
    ));

    // Point 13: Tampered post-state root
    let mut t13 = wire;
    t13[180] ^= 0x33;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t13, &auth_key),
        Err(AqkdDecoyStateQkdError::MacVerificationFailed)
    ));

    // Point 14: Tampered MAC byte
    let mut t14 = wire;
    t14[210] ^= 0x11;
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t14, &auth_key),
        Err(AqkdDecoyStateQkdError::MacVerificationFailed)
    ));

    // Point 15: Tampered endpoint collision
    let mut t15 = wire;
    let master = &wire[48..80];
    t15[80..112].copy_from_slice(master);
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&t15, &auth_key),
        Err(AqkdDecoyStateQkdError::EndpointIdentityCollision)
    ));

    // Point 16: Wrong auth key
    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        AqkdDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(AqkdDecoyStateQkdError::MacVerificationFailed)
    ));
}

#[test]
fn test_stage228_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_aqkd_node(0x61);
    let rx_target = make_test_aqkd_node(0x62);

    // Non-monotonic epoch rejection
    let mut engine = AqkdDecoyStateQkdEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let res = engine.execute_full_aqkd_lifecycle(
        PROFILE_LEO_TO_GROUND_DECOY_STATE_BB84,
        &calibration,
        &telemetry,
        10, // same epoch offered
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res,
        Err(AqkdDecoyStateQkdError::NonMonotonicEpoch {
            current_epoch: 10,
            offered_epoch: 10
        })
    ));

    // Endpoint collision rejection
    let mut engine2 = AqkdDecoyStateQkdEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_aqkd_lifecycle(
        PROFILE_LEO_TO_GROUND_DECOY_STATE_BB84,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // identical node IDs
    );
    assert!(matches!(
        res2,
        Err(AqkdDecoyStateQkdError::EndpointIdentityCollision)
    ));

    // Empty calibration rejection
    let mut engine3 = AqkdDecoyStateQkdEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_aqkd_lifecycle(
        PROFILE_LEO_TO_GROUND_DECOY_STATE_BB84,
        &[],
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res3,
        Err(AqkdDecoyStateQkdError::EmptyCalibrationEntries)
    ));

    // Empty telemetry rejection
    let mut engine4 = AqkdDecoyStateQkdEngine::new(0).with_auth_key(auth_key);
    let res4 = engine4.execute_full_aqkd_lifecycle(
        PROFILE_LEO_TO_GROUND_DECOY_STATE_BB84,
        &calibration,
        &[],
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res4,
        Err(AqkdDecoyStateQkdError::EmptyTelemetryEntries)
    ));
}
