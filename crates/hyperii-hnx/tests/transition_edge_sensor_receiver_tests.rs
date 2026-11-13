#![forbid(unsafe_code)]
//! Integration tests for Stage 170: Cryogenic Sub-Kelvin Transition-Edge Sensor (TES) Microcalorimeter & Photon-Number-Resolving Quantum Receiver Mesh Engine (`CONF-152`).

use hyperii_hnx::transition_edge_sensor_receiver::{
    make_test_tes_node, TesChannelCalibrationEntry, TesResolutionTelemetryEntry,
    TransitionEdgeSensorDescriptor, TransitionEdgeSensorEngine, TransitionEdgeSensorError,
    FLAG_ALL_TES_STAGES, MAX_TES_BIAS_CURRENT_UA, MAX_TES_ENERGY_RESOLUTION_CENTI_EV,
    MAX_TES_LATENCY_NS, MAX_TES_OPERATING_TEMP_MK, MAX_TES_PNR_FIDELITY_PERMILLE,
    MAX_TES_SENSOR_CHANNELS, MAX_TES_TIME_CONSTANT_US, MAX_TES_TRANSITION_TEMP_MK,
    MIN_TES_BIAS_CURRENT_UA, MIN_TES_ENERGY_RESOLUTION_CENTI_EV, MIN_TES_OPERATING_TEMP_MK,
    MIN_TES_PNR_FIDELITY_PERMILLE, MIN_TES_SENSOR_CHANNELS, MIN_TES_TIME_CONSTANT_US,
    MIN_TES_TRANSITION_TEMP_MK, PROFILE_FREQUENCY_MULTIPLEXED_SQUID_TES_FOCAL_PLANE_ARRAY,
    PROFILE_MOLYBDENUM_COPPER_BIPOLAR_MICROCALORIMETER_TES,
    PROFILE_TITANIUM_GOLD_PROXIMITY_BILAYER_TES, PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
    TRANSITION_EDGE_SENSOR_MAGIC, TRANSITION_EDGE_SENSOR_WIRE_LEN,
};

fn generate_calibrations(count: usize) -> Vec<TesChannelCalibrationEntry> {
    (0..count)
        .map(|i| TesChannelCalibrationEntry {
            channel_index: i as u32,
            transition_temp_mk: 120 + ((i as u32 % 20) * 5),
            bias_current_ua: 300 + ((i as u32 % 30) * 15),
            normal_resistance_mohm: 500 + ((i as u32 % 15) * 25),
        })
        .collect()
}

fn generate_telemetry(count: usize) -> Vec<TesResolutionTelemetryEntry> {
    (0..count)
        .map(|i| TesResolutionTelemetryEntry {
            channel_index: i as u32,
            energy_resolution_centi_ev: 20 + ((i as u32 % 10) * 2),
            time_constant_us: 50 + ((i as u32 % 20) * 5),
            operating_temp_mk: 30 + (i as u32 % 10),
            pnr_fidelity_permille: 975 + (i as u32 % 15),
        })
        .collect()
}

#[test]
fn integration_stage170_tes_lifecycle() {
    let seed = [0xA1u8; 32];
    let engine = TransitionEdgeSensorEngine::new(&seed);
    let tx = make_test_tes_node(0x16);
    let rx = make_test_tes_node(0x27);
    let prev_root = [0x58u8; 32];

    let profiles = [
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        PROFILE_TITANIUM_GOLD_PROXIMITY_BILAYER_TES,
        PROFILE_MOLYBDENUM_COPPER_BIPOLAR_MICROCALORIMETER_TES,
        PROFILE_FREQUENCY_MULTIPLEXED_SQUID_TES_FOCAL_PLANE_ARRAY,
    ];

    for (idx, &profile) in profiles.iter().enumerate() {
        let epoch = idx as u32 + 1;
        let cals = generate_calibrations(32);
        let telem = generate_telemetry(32);

        let desc = engine
            .execute_full_tes_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &telem,
                &tx,
                &rx,
                &prev_root,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, TRANSITION_EDGE_SENSOR_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.flags, FLAG_ALL_TES_STAGES);
        assert_eq!(desc.sensor_channels, 32);
        assert!(desc.execution_latency_ns <= MAX_TES_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), TRANSITION_EDGE_SENSOR_WIRE_LEN);

        let decoded = TransitionEdgeSensorDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire decoding must succeed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn integration_stage170_tes_16_point_tamper_matrix() {
    let seed = [0xA2u8; 32];
    let engine = TransitionEdgeSensorEngine::new(&seed);
    let tx = make_test_tes_node(0x38);
    let rx = make_test_tes_node(0x49);
    let prev_root = [0x7Au8; 32];

    let cals = generate_calibrations(16);
    let telem = generate_telemetry(16);

    let desc = engine
        .execute_full_tes_lifecycle(
            0,
            1,
            PROFILE_TITANIUM_GOLD_PROXIMITY_BILAYER_TES,
            &cals,
            &telem,
            &tx,
            &rx,
            &prev_root,
        )
        .expect("Lifecycle execution must succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile ID
        8,   // Epoch
        12,  // Sensor channels
        16,  // Transition temp
        20,  // Bias current
        24,  // Energy resolution
        28,  // Time constant
        32,  // Operating temp
        36,  // PNR fidelity
        40,  // Execution latency
        48,  // Tx master identity
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = TransitionEdgeSensorDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must trigger authentication error",
            offset
        );
    }
}

#[test]
fn integration_stage170_tes_edge_cases_and_conformance() {
    let seed = [0xA3u8; 32];
    let engine = TransitionEdgeSensorEngine::new(&seed);
    let tx = make_test_tes_node(0x5A);
    let rx = make_test_tes_node(0x6B);
    let prev_root = [0x9Cu8; 32];

    let cals = generate_calibrations(8);
    let telem = generate_telemetry(8);

    // 1. Non-monotonic epoch rejection
    let res_epoch = engine.execute_full_tes_lifecycle(
        4,
        4,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &cals,
        &telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_epoch,
        Err(TransitionEdgeSensorError::NonMonotonicEpoch { .. })
    ));

    // 2. Endpoint collision rejection
    let res_collision = engine.execute_full_tes_lifecycle(
        0,
        1,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &cals,
        &telem,
        &tx,
        &tx,
        &prev_root,
    );
    assert!(matches!(
        res_collision,
        Err(TransitionEdgeSensorError::EndpointCollision(_))
    ));

    // 3. Empty calibrations rejection
    let res_empty_cals = engine.execute_full_tes_lifecycle(
        0,
        1,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &[],
        &telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_empty_cals,
        Err(TransitionEdgeSensorError::EmptyCalibrationEntries)
    ));

    // 4. Empty telemetry rejection
    let res_empty_telem = engine.execute_full_tes_lifecycle(
        0,
        1,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &cals,
        &[],
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_empty_telem,
        Err(TransitionEdgeSensorError::EmptyTelemetryEntries)
    ));

    // 5. Invalid transition temp bounds rejection
    let mut invalid_cals = cals.clone();
    invalid_cals[0].transition_temp_mk = MAX_TES_TRANSITION_TEMP_MK + 1;
    let res_tc = engine.execute_full_tes_lifecycle(
        0,
        1,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &invalid_cals,
        &telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_tc,
        Err(TransitionEdgeSensorError::InvalidTransitionTemp { .. })
    ));

    // 6. Invalid bias current bounds rejection
    let mut invalid_bias = cals.clone();
    invalid_bias[0].bias_current_ua = MAX_TES_BIAS_CURRENT_UA + 1;
    let res_bias = engine.execute_full_tes_lifecycle(
        0,
        1,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &invalid_bias,
        &telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_bias,
        Err(TransitionEdgeSensorError::InvalidBiasCurrent { .. })
    ));

    // 7. Invalid energy resolution bounds rejection
    let mut invalid_telem = telem.clone();
    invalid_telem[0].energy_resolution_centi_ev = MAX_TES_ENERGY_RESOLUTION_CENTI_EV + 1;
    let res_res = engine.execute_full_tes_lifecycle(
        0,
        1,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &cals,
        &invalid_telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_res,
        Err(TransitionEdgeSensorError::InvalidEnergyResolution { .. })
    ));

    // 8. Invalid time constant bounds rejection
    let mut invalid_tau = telem.clone();
    invalid_tau[0].time_constant_us = MAX_TES_TIME_CONSTANT_US + 1;
    let res_tau = engine.execute_full_tes_lifecycle(
        0,
        1,
        PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
        &cals,
        &invalid_tau,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_tau,
        Err(TransitionEdgeSensorError::InvalidTimeConstant { .. })
    ));

    // 9. Conformance bounds assertions for valid descriptor
    let valid_desc = engine
        .execute_full_tes_lifecycle(
            0,
            1,
            PROFILE_FREQUENCY_MULTIPLEXED_SQUID_TES_FOCAL_PLANE_ARRAY,
            &cals,
            &telem,
            &tx,
            &rx,
            &prev_root,
        )
        .expect("Valid descriptor must succeed");

    assert!(valid_desc.sensor_channels >= MIN_TES_SENSOR_CHANNELS);
    assert!(valid_desc.sensor_channels <= MAX_TES_SENSOR_CHANNELS);
    assert!(valid_desc.transition_temp_mk >= MIN_TES_TRANSITION_TEMP_MK);
    assert!(valid_desc.transition_temp_mk <= MAX_TES_TRANSITION_TEMP_MK);
    assert!(valid_desc.bias_current_ua >= MIN_TES_BIAS_CURRENT_UA);
    assert!(valid_desc.bias_current_ua <= MAX_TES_BIAS_CURRENT_UA);
    assert!(valid_desc.energy_resolution_centi_ev >= MIN_TES_ENERGY_RESOLUTION_CENTI_EV);
    assert!(valid_desc.energy_resolution_centi_ev <= MAX_TES_ENERGY_RESOLUTION_CENTI_EV);
    assert!(valid_desc.time_constant_us >= MIN_TES_TIME_CONSTANT_US);
    assert!(valid_desc.time_constant_us <= MAX_TES_TIME_CONSTANT_US);
    assert!(valid_desc.operating_temp_mk >= MIN_TES_OPERATING_TEMP_MK);
    assert!(valid_desc.operating_temp_mk <= MAX_TES_OPERATING_TEMP_MK);
    assert!(valid_desc.pnr_fidelity_permille >= MIN_TES_PNR_FIDELITY_PERMILLE);
    assert!(valid_desc.pnr_fidelity_permille <= MAX_TES_PNR_FIDELITY_PERMILLE);
}
