#![forbid(unsafe_code)]
//! # Stage 227: Cavity Optomechanical Phonon-Polariton Frequency Converter Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/458, Stage 227
//! - CONF-209 Attestation Gate

use hyperii_crypto::cavity_phonon_polariton_converter::{
    make_test_cpfc_node, CpfcConverterCalibrationEntry, CpfcDescriptor,
    CpfcPolaritonConverterEngine, CpfcPolaritonConverterError, CpfcPolaritonTelemetryEntry,
    FLAG_ALL_CPFC_STAGES, MAX_CPFC_LATENCY_NS, PROFILE_CRYOGENIC_QUANTUM_NETWORK_REPEATER_NODE,
    PROFILE_MAGNON_PHONON_OPTICAL_HYBRID_CONVERTER,
    PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
    PROFILE_PHONONIC_POLARITON_MEMBRANE_TRANSDUCER,
};

fn sample_calibration(count: usize) -> Vec<CpfcConverterCalibrationEntry> {
    (0..count)
        .map(|i| CpfcConverterCalibrationEntry {
            channel_id: i as u32 + 1,
            microwave_freq_mhz: 5_000 + (i as u32) * 100,
            optical_wavelength_nm_scaled: 1_550_000 + (i as u32) * 50,
            cooperativity_scaled: 150 + (i as u32) * 20,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<CpfcPolaritonTelemetryEntry> {
    (0..count)
        .map(|i| CpfcPolaritonTelemetryEntry {
            mode_id: i as u32 + 1,
            conversion_efficiency_permille: 450 + ((i % 15) as u32) * 10, // 45.0% to 59.0%
            added_noise_quanta_milli: 50 + ((i % 20) as u32) * 5,         // 0.050 to 0.145 quanta
            quantum_state_fidelity_permille: 960 + ((i % 25) as u32),     // 96.0% to 98.4%
        })
        .collect()
}

#[test]
fn test_stage227_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
        PROFILE_PHONONIC_POLARITON_MEMBRANE_TRANSDUCER,
        PROFILE_MAGNON_PHONON_OPTICAL_HYBRID_CONVERTER,
        PROFILE_CRYOGENIC_QUANTUM_NETWORK_REPEATER_NODE,
    ];

    let auth_key = [0x7Bu8; 32];
    let tx_master = make_test_cpfc_node(0x31);
    let rx_target = make_test_cpfc_node(0x32);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = CpfcPolaritonConverterEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_cpfc_lifecycle(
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
        assert_eq!(desc.flags, FLAG_ALL_CPFC_STAGES);
        assert_eq!(desc.evaluated_converter_channels_count, 8);
        assert!(desc.mean_conversion_efficiency_permille >= 450);
        assert!(desc.mean_added_noise_quanta_milli <= 50_000);
        assert!(desc.mean_optomechanical_cooperativity_scaled >= 150);
        assert!(desc.mean_quantum_state_fidelity_permille >= 960);
        assert!(desc.execution_latency_ns <= MAX_CPFC_LATENCY_NS);

        let decoded =
            CpfcDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn test_stage227_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = CpfcPolaritonConverterEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);
    let tx_master = make_test_cpfc_node(0x41);
    let rx_target = make_test_cpfc_node(0x42);

    let (_, wire) = engine
        .execute_full_cpfc_lifecycle(
            PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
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
        CpfcDescriptor::from_wire_bytes(&t1, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidMagic { .. })
    ));

    // Point 2: Wrong magic byte 1
    let mut t2 = wire;
    t2[1] ^= 0x01;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t2, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidMagic { .. })
    ));

    // Point 3: Wrong magic byte 2
    let mut t3 = wire;
    t3[2] ^= 0x02;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t3, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidMagic { .. })
    ));

    // Point 4: Wrong magic byte 3
    let mut t4 = wire;
    t4[3] ^= 0x03;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t4, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidMagic { .. })
    ));

    // Point 5: Wrong version
    let mut t5 = wire;
    t5[4] = 99;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t5, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidVersion { .. })
    ));

    // Point 6: Truncated wire length
    let t6 = &wire[..239];
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(t6, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidWireLength { .. })
    ));

    // Point 7: Extended wire length
    let mut t7 = wire.to_vec();
    t7.push(0x00);
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t7, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidWireLength { .. })
    ));

    // Point 8: Invalid profile id
    let mut t8 = wire;
    t8[6] = 99;
    t8[7] = 0;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t8, &auth_key),
        Err(CpfcPolaritonConverterError::InvalidProfileId { .. })
    ));

    // Point 9: Tampered evaluated converter channels count (0)
    let mut t9 = wire;
    t9[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t9, &auth_key),
        Err(CpfcPolaritonConverterError::ConverterChannelsOutOfBounds { .. })
    ));

    // Point 10: Tampered epoch byte
    let mut t10 = wire;
    t10[8] ^= 0x01;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t10, &auth_key),
        Err(CpfcPolaritonConverterError::MacVerificationFailed)
    ));

    // Point 11: Tampered Merkle root
    let mut t11 = wire;
    t11[115] ^= 0xAA;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t11, &auth_key),
        Err(CpfcPolaritonConverterError::MacVerificationFailed)
    ));

    // Point 12: Tampered telemetry digest
    let mut t12 = wire;
    t12[150] ^= 0x55;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t12, &auth_key),
        Err(CpfcPolaritonConverterError::MacVerificationFailed)
    ));

    // Point 13: Tampered post-state root
    let mut t13 = wire;
    t13[180] ^= 0x33;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t13, &auth_key),
        Err(CpfcPolaritonConverterError::MacVerificationFailed)
    ));

    // Point 14: Tampered MAC byte
    let mut t14 = wire;
    t14[210] ^= 0x11;
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t14, &auth_key),
        Err(CpfcPolaritonConverterError::MacVerificationFailed)
    ));

    // Point 15: Tampered endpoint collision
    let mut t15 = wire;
    let master = &wire[48..80];
    t15[80..112].copy_from_slice(master);
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&t15, &auth_key),
        Err(CpfcPolaritonConverterError::EndpointIdentityCollision)
    ));

    // Point 16: Wrong auth key
    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        CpfcDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(CpfcPolaritonConverterError::MacVerificationFailed)
    ));
}

#[test]
fn test_stage227_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_cpfc_node(0x51);
    let rx_target = make_test_cpfc_node(0x52);

    // Non-monotonic epoch rejection
    let mut engine = CpfcPolaritonConverterEngine::new(5).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let res = engine.execute_full_cpfc_lifecycle(
        PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
        &calibration,
        &telemetry,
        5, // same epoch offered
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res,
        Err(CpfcPolaritonConverterError::NonMonotonicEpoch {
            current_epoch: 5,
            offered_epoch: 5
        })
    ));

    // Endpoint collision rejection
    let mut engine2 = CpfcPolaritonConverterEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_cpfc_lifecycle(
        PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // identical node IDs
    );
    assert!(matches!(
        res2,
        Err(CpfcPolaritonConverterError::EndpointIdentityCollision)
    ));

    // Empty calibration rejection
    let mut engine3 = CpfcPolaritonConverterEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_cpfc_lifecycle(
        PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
        &[],
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res3,
        Err(CpfcPolaritonConverterError::EmptyCalibrationEntries)
    ));

    // Empty telemetry rejection
    let mut engine4 = CpfcPolaritonConverterEngine::new(0).with_auth_key(auth_key);
    let res4 = engine4.execute_full_cpfc_lifecycle(
        PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
        &calibration,
        &[],
        1,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res4,
        Err(CpfcPolaritonConverterError::EmptyTelemetryEntries)
    ));
}
