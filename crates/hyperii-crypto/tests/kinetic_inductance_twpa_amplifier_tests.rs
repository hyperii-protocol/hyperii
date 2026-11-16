#![forbid(unsafe_code)]
//! # Stage 229: Kinetic Inductance TWPA Parametric Amplifier Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/460, Stage 229
//! - CONF-211 Attestation Gate

use hyperii_crypto::kinetic_inductance_twpa_amplifier::{
    make_test_twpa_node, TwpaDescriptor, TwpaParametricAmplifierEngine,
    TwpaParametricAmplifierError, TwpaPumpCalibrationEntry, TwpaTelemetryEntry,
    FLAG_ALL_TWPA_STAGES, MAX_TWPA_LATENCY_NS, PROFILE_CRYOGENIC_DILUTION_MULTI_QUBIT_READOUT,
    PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_TWPA, PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
    PROFILE_SQUID_ARRAY_SNAIL_THREE_WAVE_MIXING_TWPA, TWPA_PARAMETRIC_AMPLIFIER_MAGIC,
    TWPA_PARAMETRIC_AMPLIFIER_VERSION, TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<TwpaPumpCalibrationEntry> {
    (0..count)
        .map(|i| TwpaPumpCalibrationEntry {
            channel_id: i as u32 + 1,
            pump_frequency_mhz: 7_000 + (i as u32) * 50,
            pump_power_dbm_scaled_100: 1_200 + (i as u32) * 10,
            phase_mismatch_rad_scaled_1e4: 40 + ((i % 10) as u32) * 2,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<TwpaTelemetryEntry> {
    (0..count)
        .map(|i| TwpaTelemetryEntry {
            mode_id: i as u32 + 1,
            measured_gain_db_scaled_100: 2_000 + ((i % 15) as u32) * 20, // 20.00 dB to 22.80 dB
            added_noise_quanta_milli: 500 + ((i % 20) as u32) * 10,      // 0.500 to 0.690 quanta
            saturation_power_dbm_scaled_100: 9_500 + ((i % 10) as u32) * 15,
        })
        .collect()
}

#[test]
fn test_stage229_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
        PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_TWPA,
        PROFILE_SQUID_ARRAY_SNAIL_THREE_WAVE_MIXING_TWPA,
        PROFILE_CRYOGENIC_DILUTION_MULTI_QUBIT_READOUT,
    ];

    let auth_key = [0x7Cu8; 32];
    let tx_master = make_test_twpa_node(0x51);
    let rx_target = make_test_twpa_node(0x52);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = TwpaParametricAmplifierEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_twpa_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, TWPA_PARAMETRIC_AMPLIFIER_MAGIC);
        assert_eq!(desc.version, TWPA_PARAMETRIC_AMPLIFIER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_TWPA_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_readout_modes_count, 8);
        assert!(desc.mean_gain_db_scaled_100 >= 1000);
        assert!(desc.mean_added_noise_quanta_milli >= 450);
        assert!(desc.mean_instantaneous_bandwidth_mhz >= 500);
        assert!(desc.mean_phase_matching_efficiency_permille >= 800);
        assert!(desc.mean_noise_temperature_mk >= 200);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_TWPA_LATENCY_NS);

        assert_eq!(wire.len(), TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN);

        let decoded =
            TwpaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage229_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_twpa_node(0x61);
    let rx_target = make_test_twpa_node(0x62);

    let mut engine = TwpaParametricAmplifierEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_twpa_lifecycle(
            PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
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
        12,  // Evaluated readout modes count
        16,  // Mean gain
        20,  // Mean added noise quanta
        24,  // Mean bandwidth
        28,  // Mean saturation power
        32,  // Mean phase matching
        36,  // Mean noise temperature
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = TwpaDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x33u8; 32];
    let res_wrong_key = TwpaDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(TwpaParametricAmplifierError::MacVerificationFailed)
    );
}

#[test]
fn test_stage229_edge_cases_and_monotonicity() {
    let auth_key = [0x42u8; 32];
    let tx_master = make_test_twpa_node(0x71);
    let rx_target = make_test_twpa_node(0x72);

    let mut engine = TwpaParametricAmplifierEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_twpa_lifecycle(
        PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(TwpaParametricAmplifierError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = TwpaParametricAmplifierEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_twpa_lifecycle(
        PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(
        err_col,
        Err(TwpaParametricAmplifierError::EndpointIdentityCollision)
    );

    // Empty calibration entries
    let mut engine_empty_cal = TwpaParametricAmplifierEngine::new(0).with_auth_key(auth_key);
    let err_empty_cal = engine_empty_cal.execute_full_twpa_lifecycle(
        PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
        &[],
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty_cal,
        Err(TwpaParametricAmplifierError::EmptyCalibrationEntries)
    );

    // Empty telemetry entries
    let mut engine_empty_tel = TwpaParametricAmplifierEngine::new(0).with_auth_key(auth_key);
    let err_empty_tel = engine_empty_tel.execute_full_twpa_lifecycle(
        PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
        &calibration,
        &[],
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty_tel,
        Err(TwpaParametricAmplifierError::EmptyTelemetryEntries)
    );

    // Invalid profile ID
    let mut engine_prof = TwpaParametricAmplifierEngine::new(0).with_auth_key(auth_key);
    let err_prof = engine_prof.execute_full_twpa_lifecycle(
        999,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_prof,
        Err(TwpaParametricAmplifierError::InvalidProfileId { profile_id: 999 })
    );

    // Mismatched entry count
    let short_telemetry = sample_telemetry(3);
    let mut engine_mis = TwpaParametricAmplifierEngine::new(0).with_auth_key(auth_key);
    let err_mis = engine_mis.execute_full_twpa_lifecycle(
        PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
        &calibration,
        &short_telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_mis,
        Err(TwpaParametricAmplifierError::MismatchedEntryCount {
            calibration_count: 4,
            telemetry_count: 3,
        })
    );
}
