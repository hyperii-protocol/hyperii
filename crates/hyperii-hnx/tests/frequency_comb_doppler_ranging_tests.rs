#![forbid(unsafe_code)]
//! # Stage 226: Frequency Comb Optical Doppler Ranging Integration Tests
//!
//! Normative References:
//! - ADR-001/005/011/309/311/360/397/457, Stage 226
//! - CONF-208 Attestation Gate

use hyperii_hnx::frequency_comb_doppler_ranging::{
    make_test_fcdr_node, FcdrCombCalibrationEntry, FcdrDescriptor, FcdrDopplerRangingEngine,
    FcdrDopplerRangingError, FcdrRangingTelemetryEntry, FLAG_ALL_FCDR_STAGES, MAX_FCDR_LATENCY_NS,
    PROFILE_ATMOSPHERIC_TURBULENCE_DISPERSION_COMPENSATED,
    PROFILE_DEEP_SPACE_TRANSIT_OPTICAL_METROLOGY_MESH,
    PROFILE_INTER_SATELLITE_COHERENT_DOPPLER_TRACKING, PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
};

fn sample_calibration(count: usize) -> Vec<FcdrCombCalibrationEntry> {
    (0..count)
        .map(|i| FcdrCombCalibrationEntry {
            comb_tooth_id: i as u32 + 1,
            center_freq_thz_scaled: 193_000 + (i as u32) * 50,
            repetition_rate_offset_hz: (i as u32) * 15,
            comb_linewidth_khz: 10 + (i as u32) % 10,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<FcdrRangingTelemetryEntry> {
    (0..count)
        .map(|i| FcdrRangingTelemetryEntry {
            link_id: i as u32 + 1,
            measured_range_ps: 15_000_000 + (i as u32) * 200,
            doppler_frequency_shift_hz: 4_000 + (i as u32) * 80,
            cross_correlation_snr_cb: 300 + ((i % 20) as u32) * 10,
        })
        .collect()
}

#[test]
fn test_stage226_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
        PROFILE_INTER_SATELLITE_COHERENT_DOPPLER_TRACKING,
        PROFILE_ATMOSPHERIC_TURBULENCE_DISPERSION_COMPENSATED,
        PROFILE_DEEP_SPACE_TRANSIT_OPTICAL_METROLOGY_MESH,
    ];

    let auth_key = [0x6Bu8; 32];
    let tx_master = make_test_fcdr_node(0x41);
    let rx_target = make_test_fcdr_node(0x42);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = FcdrDopplerRangingEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(16);
        let telemetry = sample_telemetry(16);

        let (desc, wire) = engine
            .execute_full_fcdr_lifecycle(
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
        assert_eq!(desc.flags, FLAG_ALL_FCDR_STAGES);
        assert_eq!(desc.evaluated_comb_teeth_count, 16);
        assert_eq!(desc.mean_repetition_rate_mhz, 1_000);
        assert!(desc.mean_ranging_precision_fs >= 1);
        assert!(desc.mean_doppler_velocity_resolution_um_per_sec >= 1);
        assert!(desc.mean_carrier_envelope_offset_stability_permille >= 800);
        assert!(desc.mean_optical_snr_cb >= 300);
        assert!(desc.execution_latency_ns <= MAX_FCDR_LATENCY_NS);

        let decoded =
            FcdrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn test_stage226_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = FcdrDopplerRangingEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);
    let tx_master = make_test_fcdr_node(0x51);
    let rx_target = make_test_fcdr_node(0x52);

    let (_, wire) = engine
        .execute_full_fcdr_lifecycle(
            PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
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
        FcdrDescriptor::from_wire_bytes(&t1, &auth_key),
        Err(FcdrDopplerRangingError::InvalidMagic { .. })
    ));

    // Point 2: Wrong magic byte 1
    let mut t2 = wire;
    t2[1] ^= 0x01;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t2, &auth_key),
        Err(FcdrDopplerRangingError::InvalidMagic { .. })
    ));

    // Point 3: Wrong magic byte 2
    let mut t3 = wire;
    t3[2] ^= 0x02;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t3, &auth_key),
        Err(FcdrDopplerRangingError::InvalidMagic { .. })
    ));

    // Point 4: Wrong magic byte 3
    let mut t4 = wire;
    t4[3] ^= 0x03;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t4, &auth_key),
        Err(FcdrDopplerRangingError::InvalidMagic { .. })
    ));

    // Point 5: Wrong version
    let mut t5 = wire;
    t5[4] = 99;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t5, &auth_key),
        Err(FcdrDopplerRangingError::InvalidVersion { .. })
    ));

    // Point 6: Truncated wire length
    let t6 = &wire[..239];
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(t6, &auth_key),
        Err(FcdrDopplerRangingError::InvalidWireLength { .. })
    ));

    // Point 7: Extended wire length
    let mut t7 = wire.to_vec();
    t7.push(0x00);
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t7, &auth_key),
        Err(FcdrDopplerRangingError::InvalidWireLength { .. })
    ));

    // Point 8: Invalid profile id
    let mut t8 = wire;
    t8[6] = 99;
    t8[7] = 0;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t8, &auth_key),
        Err(FcdrDopplerRangingError::InvalidProfileId { .. })
    ));

    // Point 9: Tampered comb teeth count (less than MIN 16)
    let mut t9 = wire;
    t9[12..16].copy_from_slice(&8u32.to_le_bytes());
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t9, &auth_key),
        Err(FcdrDopplerRangingError::CombTeethOutOfBounds { .. })
    ));

    // Point 10: Tampered epoch byte
    let mut t10 = wire;
    t10[8] ^= 0x01;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t10, &auth_key),
        Err(FcdrDopplerRangingError::MacVerificationFailed)
    ));

    // Point 11: Tampered Merkle root
    let mut t11 = wire;
    t11[115] ^= 0xAA;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t11, &auth_key),
        Err(FcdrDopplerRangingError::MacVerificationFailed)
    ));

    // Point 12: Tampered telemetry digest
    let mut t12 = wire;
    t12[150] ^= 0x55;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t12, &auth_key),
        Err(FcdrDopplerRangingError::MacVerificationFailed)
    ));

    // Point 13: Tampered post-state root
    let mut t13 = wire;
    t13[180] ^= 0x33;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t13, &auth_key),
        Err(FcdrDopplerRangingError::MacVerificationFailed)
    ));

    // Point 14: Tampered MAC byte
    let mut t14 = wire;
    t14[210] ^= 0x11;
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t14, &auth_key),
        Err(FcdrDopplerRangingError::MacVerificationFailed)
    ));

    // Point 15: Tampered endpoint collision
    let mut t15 = wire;
    let master = &wire[48..80];
    t15[80..112].copy_from_slice(master);
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&t15, &auth_key),
        Err(FcdrDopplerRangingError::EndpointIdentityCollision)
    ));

    // Point 16: Wrong auth key
    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        FcdrDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(FcdrDopplerRangingError::MacVerificationFailed)
    ));
}

#[test]
fn test_stage226_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_fcdr_node(0x61);
    let rx_target = make_test_fcdr_node(0x62);

    // Non-monotonic epoch rejection
    let mut engine = FcdrDopplerRangingEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let res = engine.execute_full_fcdr_lifecycle(
        PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
        &calibration,
        &telemetry,
        10, // same epoch offered
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res,
        Err(FcdrDopplerRangingError::NonMonotonicEpoch {
            current_epoch: 10,
            offered_epoch: 10
        })
    ));

    // Endpoint collision rejection
    let mut engine2 = FcdrDopplerRangingEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_fcdr_lifecycle(
        PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // identical node IDs
    );
    assert!(matches!(
        res2,
        Err(FcdrDopplerRangingError::EndpointIdentityCollision)
    ));

    // Empty calibration rejection
    let mut engine3 = FcdrDopplerRangingEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_fcdr_lifecycle(
        PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
        &[],
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res3,
        Err(FcdrDopplerRangingError::EmptyCalibrationEntries)
    ));

    // Empty telemetry rejection
    let mut engine4 = FcdrDopplerRangingEngine::new(0).with_auth_key(auth_key);
    let res4 = engine4.execute_full_fcdr_lifecycle(
        PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
        &calibration,
        &[],
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res4,
        Err(FcdrDopplerRangingError::EmptyTelemetryEntries)
    ));
}
