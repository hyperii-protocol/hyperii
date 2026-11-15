#![forbid(unsafe_code)]
//! # Stage 194 Integration Tests: Phase-Sensitive Optical Time-Domain Reflectometry (Φ-OTDR) High-Frequency Acoustic Emission & Transient Localization Mesh Engine

use hyperii_hnx::phi_otdr_acoustic_emission::{
    make_test_hpoa_node, HpoaAcousticEmissionDescriptor, HpoaAcousticEmissionEngine,
    HpoaAcousticEmissionError, HpoaAcousticTransientTelemetryEntry,
    HpoaInterferometerCalibrationEntry, FLAG_ALL_HPOA_STAGES, HPOA_ACOUSTIC_EMISSION_MAGIC,
    HPOA_ACOUSTIC_EMISSION_VERSION, HPOA_ACOUSTIC_EMISSION_WIRE_LEN, MAX_HPOA_LATENCY_NS,
    PROFILE_HIGH_FREQUENCY_ULTRASONIC_ACOUSTIC_EMISSION_OTDR,
    PROFILE_PIPELINE_TRANSIENT_RUPTURE_WAVEFRONT_LOCALIZATION,
    PROFILE_RAIL_TRANSIT_WHEEL_FLAT_DYNAMIC_IMPACT_OTDR,
    PROFILE_SURFACE_ACOUSTIC_WAVE_INTRUSION_INTERFEROMETRIC_MESH,
};

fn generate_test_calibrations(count: usize) -> Vec<HpoaInterferometerCalibrationEntry> {
    (0..count)
        .map(|i| HpoaInterferometerCalibrationEntry {
            segment_index: i as u32,
            sensing_fiber_length_meters: 2_000 + ((i % 20) as u32) * 500,
            acoustic_sampling_rate_khz: 50 + ((i % 15) as u32) * 20,
            spatial_resolution_cm: 20 + ((i % 25) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HpoaAcousticTransientTelemetryEntry> {
    (0..count)
        .map(|i| HpoaAcousticTransientTelemetryEntry {
            segment_index: i as u32,
            strain_resolution_picostrain: 50 + ((i % 30) as u32) * 25,
            acoustic_frequency_peak_hz: 10_000 + ((i % 20) as u32) * 5_000,
            signal_to_noise_ratio_scaled: 250 + ((i % 10) as u32) * 20,
        })
        .collect()
}

#[test]
fn integration_stage194_hpoa_acoustic_emission_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_HIGH_FREQUENCY_ULTRASONIC_ACOUSTIC_EMISSION_OTDR,
        PROFILE_PIPELINE_TRANSIENT_RUPTURE_WAVEFRONT_LOCALIZATION,
        PROFILE_SURFACE_ACOUSTIC_WAVE_INTRUSION_INTERFEROMETRIC_MESH,
        PROFILE_RAIL_TRANSIT_WHEEL_FLAT_DYNAMIC_IMPACT_OTDR,
    ];

    let mut current_epoch = 100;
    let mut engine = HpoaAcousticEmissionEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hpoa_node((0x10 + step_idx) as u8);
        let node_b = make_test_hpoa_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hpoa_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), HPOA_ACOUSTIC_EMISSION_WIRE_LEN);
        assert_eq!(desc.magic, HPOA_ACOUSTIC_EMISSION_MAGIC);
        assert_eq!(desc.version, HPOA_ACOUSTIC_EMISSION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HPOA_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_segment_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HPOA_LATENCY_NS);

        let decoded = HpoaAcousticEmissionDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage194_hpoa_acoustic_emission_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_hpoa_node(0x33);
    let node_b = make_test_hpoa_node(0x77);

    let mut engine = HpoaAcousticEmissionEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_hpoa_lifecycle(
            PROFILE_HIGH_FREQUENCY_ULTRASONIC_ACOUSTIC_EMISSION_OTDR,
            &calibrations,
            &telemetry,
            60,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        1,   // magic[1]
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // evaluated_segment_count
        16,  // mean_sensing_fiber_length_meters
        20,  // mean_acoustic_sampling_rate_khz
        28,  // mean_strain_resolution_picostrain
        40,  // execution_latency_ns
        48,  // tx_master_hgei[0]
        80,  // rx_target_hgei[0]
        112, // interferometer_calibration_merkle_root[0]
        144, // acoustic_transient_digest[0]
        208, // keyed_blake3_mac[0]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        let res = HpoaAcousticEmissionDescriptor::from_wire_bytes(&corrupted, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage194_hpoa_acoustic_emission_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HpoaAcousticEmissionEngine::new(10).with_auth_key(auth_key);
    let node_a = make_test_hpoa_node(0x42);
    let node_b = make_test_hpoa_node(0x84);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Identical endpoint rejection
    let res = engine.execute_full_hpoa_lifecycle(
        PROFILE_PIPELINE_TRANSIENT_RUPTURE_WAVEFRONT_LOCALIZATION,
        &calibrations,
        &telemetry,
        15,
        &node_a,
        &node_a,
    );
    assert!(matches!(
        res,
        Err(HpoaAcousticEmissionError::EndpointIdentityCollision)
    ));

    // Mismatched calibrations vs telemetry count
    let short_tele = generate_test_telemetry(4);
    let mut step_engine = HpoaAcousticEmissionEngine::new(20);
    step_engine
        .step1_calibrate_interferometer(
            PROFILE_SURFACE_ACOUSTIC_WAVE_INTRUSION_INTERFEROMETRIC_MESH,
            &calibrations,
        )
        .unwrap();
    let res = step_engine.step2_measure_acoustic_transients(&short_tele);
    assert!(matches!(
        res,
        Err(HpoaAcousticEmissionError::MismatchedEntryCount {
            cal_count: 8,
            tele_count: 4
        })
    ));

    // Non-monotonic epoch latching
    let mut mono_engine = HpoaAcousticEmissionEngine::new(50);
    mono_engine
        .step1_calibrate_interferometer(
            PROFILE_RAIL_TRANSIT_WHEEL_FLAT_DYNAMIC_IMPACT_OTDR,
            &calibrations,
        )
        .unwrap();
    mono_engine
        .step2_measure_acoustic_transients(&telemetry)
        .unwrap();
    let res = mono_engine.step3_latch_hpoa_state(45, &node_a, &node_b);
    assert!(matches!(
        res,
        Err(HpoaAcousticEmissionError::NonMonotonicEpoch {
            last_epoch: 50,
            proposed: 45
        })
    ));
}
