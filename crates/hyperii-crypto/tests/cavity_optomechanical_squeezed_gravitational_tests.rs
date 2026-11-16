#![forbid(unsafe_code)]
//! # Stage 225: Cavity Optomechanical Squeezed Vacuum Gravitational Wave Interferometer Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/456, Stage 225
//! - CONF-207 Attestation Gate

use hyperii_crypto::cavity_optomechanical_squeezed_gravitational::{
    make_test_osgw_node, OsgwDescriptor, OsgwQuadratureTelemetryEntry,
    OsgwSqueezedGravitationalEngine, OsgwSqueezedGravitationalError, OsgwSqueezerCalibrationEntry,
    FLAG_ALL_OSGW_STAGES, MAX_OSGW_LATENCY_NS, PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
    PROFILE_FREQUENCY_DEPENDENT_SQUEEZED_VACUUM_SOURCE,
    PROFILE_HIGH_FREQUENCY_PHONON_OPTOMECHANICAL_TRANSDUCER,
    PROFILE_SPACE_BASED_OPTICAL_BENCH_INTERFEROMETER,
};

fn sample_calibration(count: usize) -> Vec<OsgwSqueezerCalibrationEntry> {
    (0..count)
        .map(|i| OsgwSqueezerCalibrationEntry {
            cavity_id: i as u32 + 1,
            finesse_scaled: 40_000 + (i as u32) * 2_000,
            detuning_hz: 500 + (i as u32) * 50,
            filter_bandwidth_hz: 200 + (i as u32) * 20,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<OsgwQuadratureTelemetryEntry> {
    (0..count)
        .map(|i| OsgwQuadratureTelemetryEntry {
            mode_id: i as u32 + 1,
            squeezing_factor_db_scaled: 100 + ((i % 15) as u32) * 5, // 10.0 to 17.5 dB
            anti_squeezing_factor_db_scaled: 200 + ((i % 15) as u32) * 10, // 20.0 to 35.0 dB
            homodyne_fringe_visibility_permille: 970 + ((i % 25) as u32), // 97.0% to 99.5%
        })
        .collect()
}

#[test]
fn test_stage225_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
        PROFILE_FREQUENCY_DEPENDENT_SQUEEZED_VACUUM_SOURCE,
        PROFILE_SPACE_BASED_OPTICAL_BENCH_INTERFEROMETER,
        PROFILE_HIGH_FREQUENCY_PHONON_OPTOMECHANICAL_TRANSDUCER,
    ];

    let auth_key = [0x7Au8; 32];
    let tx_master = make_test_osgw_node(0x31);
    let rx_target = make_test_osgw_node(0x32);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = OsgwSqueezedGravitationalEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_osgw_lifecycle(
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
        assert_eq!(desc.flags, FLAG_ALL_OSGW_STAGES);
        assert_eq!(desc.evaluated_filter_modes_count, 8);
        assert!(desc.mean_squeezing_factor_db_scaled >= 100);
        assert!(desc.mean_anti_squeezing_factor_db_scaled >= 200);
        assert!(desc.mean_homodyne_visibility_permille >= 970);
        assert!(desc.mean_photodetection_efficiency_permille >= 960);
        assert!(desc.mean_strain_sensitivity_scaled_1e23 >= 1);
        assert!(desc.execution_latency_ns <= MAX_OSGW_LATENCY_NS);

        let decoded =
            OsgwDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn test_stage225_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = OsgwSqueezedGravitationalEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);
    let tx_master = make_test_osgw_node(0x41);
    let rx_target = make_test_osgw_node(0x42);

    let (_, wire) = engine
        .execute_full_osgw_lifecycle(
            PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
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
        OsgwDescriptor::from_wire_bytes(&t1, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidMagic { .. })
    ));

    // Point 2: Wrong magic byte 1
    let mut t2 = wire;
    t2[1] ^= 0x01;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t2, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidMagic { .. })
    ));

    // Point 3: Wrong magic byte 2
    let mut t3 = wire;
    t3[2] ^= 0x02;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t3, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidMagic { .. })
    ));

    // Point 4: Wrong magic byte 3
    let mut t4 = wire;
    t4[3] ^= 0x03;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t4, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidMagic { .. })
    ));

    // Point 5: Wrong version
    let mut t5 = wire;
    t5[4] = 99;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t5, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidVersion { .. })
    ));

    // Point 6: Truncated wire length
    let t6 = &wire[..239];
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(t6, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidWireLength { .. })
    ));

    // Point 7: Extended wire length
    let mut t7 = wire.to_vec();
    t7.push(0x00);
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t7, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidWireLength { .. })
    ));

    // Point 8: Invalid profile id
    let mut t8 = wire;
    t8[6] = 99;
    t8[7] = 0;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t8, &auth_key),
        Err(OsgwSqueezedGravitationalError::InvalidProfileId { .. })
    ));

    // Point 9: Tampered evaluated filter modes count (0)
    let mut t9 = wire;
    t9[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t9, &auth_key),
        Err(OsgwSqueezedGravitationalError::FilterModesOutOfBounds { .. })
    ));

    // Point 10: Tampered epoch byte
    let mut t10 = wire;
    t10[8] ^= 0x01;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t10, &auth_key),
        Err(OsgwSqueezedGravitationalError::MacVerificationFailed)
    ));

    // Point 11: Tampered Merkle root
    let mut t11 = wire;
    t11[115] ^= 0xAA;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t11, &auth_key),
        Err(OsgwSqueezedGravitationalError::MacVerificationFailed)
    ));

    // Point 12: Tampered telemetry digest
    let mut t12 = wire;
    t12[150] ^= 0x55;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t12, &auth_key),
        Err(OsgwSqueezedGravitationalError::MacVerificationFailed)
    ));

    // Point 13: Tampered post-state root
    let mut t13 = wire;
    t13[180] ^= 0x33;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t13, &auth_key),
        Err(OsgwSqueezedGravitationalError::MacVerificationFailed)
    ));

    // Point 14: Tampered MAC byte
    let mut t14 = wire;
    t14[210] ^= 0x11;
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t14, &auth_key),
        Err(OsgwSqueezedGravitationalError::MacVerificationFailed)
    ));

    // Point 15: Tampered endpoint collision
    let mut t15 = wire;
    let master = &wire[48..80];
    t15[80..112].copy_from_slice(master);
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&t15, &auth_key),
        Err(OsgwSqueezedGravitationalError::EndpointIdentityCollision)
    ));

    // Point 16: Wrong auth key
    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        OsgwDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(OsgwSqueezedGravitationalError::MacVerificationFailed)
    ));
}

#[test]
fn test_stage225_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_osgw_node(0x51);
    let rx_target = make_test_osgw_node(0x52);

    // Non-monotonic epoch rejection
    let mut engine = OsgwSqueezedGravitationalEngine::new(5).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let res = engine.execute_full_osgw_lifecycle(
        PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
        &calibration,
        &telemetry,
        5, // offering same epoch (not strictly monotonic)
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res,
        Err(OsgwSqueezedGravitationalError::NonMonotonicEpoch {
            current_epoch: 5,
            offered_epoch: 5
        })
    ));

    // Endpoint collision rejection
    let mut engine2 = OsgwSqueezedGravitationalEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_osgw_lifecycle(
        PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // identical node IDs
    );
    assert!(matches!(
        res2,
        Err(OsgwSqueezedGravitationalError::EndpointIdentityCollision)
    ));

    // Empty calibration rejection
    let mut engine3 = OsgwSqueezedGravitationalEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_osgw_lifecycle(
        PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
        &[],
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res3,
        Err(OsgwSqueezedGravitationalError::EmptyCalibrationEntries)
    ));

    // Empty telemetry rejection
    let mut engine4 = OsgwSqueezedGravitationalEngine::new(0).with_auth_key(auth_key);
    let res4 = engine4.execute_full_osgw_lifecycle(
        PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
        &calibration,
        &[],
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res4,
        Err(OsgwSqueezedGravitationalError::EmptyTelemetryEntries)
    ));
}
