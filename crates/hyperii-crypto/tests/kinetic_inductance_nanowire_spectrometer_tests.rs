#![forbid(unsafe_code)]
//! # Stage 231: Cryogenic Superconducting Nanowire Kinetic Inductance Single-Photon Spectrometer Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/462, Stage 231
//! - CONF-213 Attestation Gate

use hyperii_crypto::kinetic_inductance_nanowire_spectrometer::{
    make_test_snis_node, SnisDescriptor, SnisPixelCalibrationEntry, SnisSpectrometerEngine,
    SnisSpectrometerError, SnisTelemetryEntry, FLAG_ALL_SNIS_STAGES, MAX_SNIS_LATENCY_NS,
    PROFILE_DEEP_SPACE_INFRARED_EXOPLANET_SPECTROSCOPY,
    PROFILE_DISORDERED_GRANULAR_ALUMINUM_ENERGY_RESOLVING_ARRAY,
    PROFILE_SUB_KELVIN_MULTICOLOR_QUANTUM_NETWORK_RECEIVER,
    PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER, SNIS_SPECTROMETER_MAGIC,
    SNIS_SPECTROMETER_VERSION, SNIS_SPECTROMETER_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<SnisPixelCalibrationEntry> {
    (0..count)
        .map(|i| SnisPixelCalibrationEntry {
            pixel_id: i as u32 + 1,
            resonance_frequency_mhz: 3_500 + (i as u32) * 25,
            critical_current_microamp: 20 + ((i % 15) as u32),
            energy_resolution_ev_scaled_1e4: 150 + ((i % 10) as u32) * 5,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SnisTelemetryEntry> {
    (0..count)
        .map(|i| SnisTelemetryEntry {
            channel_id: i as u32 + 1,
            photon_count_cps: 40_000 + ((i % 10) as u32) * 1_000,
            dark_count_rate_cps: 5 + ((i % 5) as u32),
            timing_jitter_ps: 12 + ((i % 8) as u32),
        })
        .collect()
}

#[test]
fn test_stage231_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER,
        PROFILE_DISORDERED_GRANULAR_ALUMINUM_ENERGY_RESOLVING_ARRAY,
        PROFILE_DEEP_SPACE_INFRARED_EXOPLANET_SPECTROSCOPY,
        PROFILE_SUB_KELVIN_MULTICOLOR_QUANTUM_NETWORK_RECEIVER,
    ];

    let auth_key = [0x6Bu8; 32];
    let tx_master = make_test_snis_node(0x41);
    let rx_target = make_test_snis_node(0x42);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnisSpectrometerEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_snis_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, SNIS_SPECTROMETER_MAGIC);
        assert_eq!(desc.version, SNIS_SPECTROMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNIS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_pixels_count, 8);
        assert!(desc.mean_detection_efficiency_permille >= 900);
        assert!(desc.mean_energy_resolving_power_scaled >= 50);
        assert!(desc.mean_timing_jitter_ps >= 1);
        assert!(desc.mean_kinetic_inductance_fraction_permille >= 800);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_SNIS_LATENCY_NS);

        assert_eq!(wire.len(), SNIS_SPECTROMETER_WIRE_LEN);

        let decoded =
            SnisDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage231_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_snis_node(0x71);
    let rx_target = make_test_snis_node(0x72);

    let mut engine = SnisSpectrometerEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_snis_lifecycle(
            PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER,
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
        12,  // Evaluated pixels count
        16,  // Mean detection efficiency
        20,  // Mean energy resolving power
        24,  // Mean timing jitter
        28,  // Mean dark count rate
        32,  // Mean maximum count rate
        36,  // Mean kinetic inductance fraction
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = SnisDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x33u8; 32];
    let res_wrong_key = SnisDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(SnisSpectrometerError::MacVerificationFailed)
    );
}

#[test]
fn test_stage231_edge_cases_and_monotonicity() {
    let auth_key = [0x42u8; 32];
    let tx_master = make_test_snis_node(0x81);
    let rx_target = make_test_snis_node(0x82);

    let mut engine = SnisSpectrometerEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_snis_lifecycle(
        PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(SnisSpectrometerError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = SnisSpectrometerEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_snis_lifecycle(
        PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(
        err_col,
        Err(SnisSpectrometerError::EndpointIdentityCollision)
    );

    // Empty calibration entries
    let mut engine_empty = SnisSpectrometerEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_pixel_array_and_energy_calibration(
        PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty,
        Err(SnisSpectrometerError::EmptyCalibrationEntries)
    );
}
