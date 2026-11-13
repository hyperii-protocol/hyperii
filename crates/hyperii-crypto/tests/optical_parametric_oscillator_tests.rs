#![forbid(unsafe_code)]
//! Integration tests for Stage 157: Quantum Optical Parametric Oscillator (OPO) Squeezed Light & Continuous-Variable Quantum Key Distribution (CV-QKD) Mesh Engine.

use hyperii_crypto::{
    blake3_hash, make_test_opo_node, HomodyneTelemetryEntry, OpoChannelCalibrationEntry,
    OpticalParametricOscillatorDescriptor, OpticalParametricOscillatorEngine,
    OpticalParametricOscillatorError, FLAG_ALL_OPO_STAGES, MAX_ANTI_SQUEEZING_CB,
    MAX_EXCESS_NOISE_MILLI_SNU, MAX_HOMODYNE_EFFICIENCY_PERMILLE, MAX_OPO_CHANNELS,
    MAX_OPO_LATENCY_NS, MAX_OPO_WAVELENGTH_PM, MAX_PUMP_POWER_MW, MAX_SQUEEZING_LEVEL_CB,
    MIN_ANTI_SQUEEZING_CB, MIN_EXCESS_NOISE_MILLI_SNU, MIN_HOMODYNE_EFFICIENCY_PERMILLE,
    MIN_OPO_CHANNELS, MIN_OPO_WAVELENGTH_PM, MIN_PUMP_POWER_MW, MIN_SQUEEZING_LEVEL_CB,
    OPTICAL_PARAMETRIC_OSCILLATOR_MAGIC, OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN,
    PROFILE_CONTINUOUS_VARIABLE_EPR_NODE, PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
    PROFILE_PPLN_WAVEGUIDE_HIGH_SQUEEZING, PROFILE_SILICON_NITRIDE_KERR_SQUEEZER,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<OpoChannelCalibrationEntry> {
    (0..count)
        .map(|i| OpoChannelCalibrationEntry {
            channel_index: i as u32,
            optical_wavelength_pm: 1_550_000 + ((i as u32 % 25) * 100),
            cavity_finesse: 6_000 + ((i as u32 % 15) * 200),
            pump_power_mw: 60 + ((i as u32 % 12) * 10),
            phase_matching_temp_mk: 325_000 + ((i as u32 % 20) * 400),
            calibration_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<HomodyneTelemetryEntry> {
    (0..count)
        .map(|i| HomodyneTelemetryEntry {
            sample_index: i as u32,
            squeezing_level_cb: 110 + ((i as u32 % 20) * 2),
            anti_squeezing_cb: 190 + ((i as u32 % 15) * 3),
            homodyne_efficiency_permille: 960 + (i as u32 % 8),
            excess_noise_milli_snu: 25 + (i as u32 % 10),
            quadrature_angle_mrad: 1_570 + (i as u16 % 50),
            secret_key_rate_kbps: 1_500 + (i as u16 % 300),
        })
        .collect()
}

#[test]
fn integration_stage157_optical_parametric_oscillator_lifecycle() {
    let alice = make_test_opo_node(0x17);
    let bob = make_test_opo_node(0x27);

    let seed_key = [0x8Eu8; 32];
    let engine = OpticalParametricOscillatorEngine::new(&seed_key);

    let profiles = [
        PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
        PROFILE_PPLN_WAVEGUIDE_HIGH_SQUEEZING,
        PROFILE_SILICON_NITRIDE_KERR_SQUEEZER,
        PROFILE_CONTINUOUS_VARIABLE_EPR_NODE,
    ];

    let mut prev_root = [0x17u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(32);
        let readings = sample_telemetry_readings(32);

        let desc = engine
            .execute_full_opo_cv_qkd_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &readings,
                &alice,
                &bob,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, OPTICAL_PARAMETRIC_OSCILLATOR_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_OPO_STAGES);
        assert_eq!(desc.opo_profile, profile);
        assert_eq!(desc.opo_epoch, epoch);
        assert_eq!(desc.channel_count, 32);
        assert!(desc.channel_count >= MIN_OPO_CHANNELS);
        assert!(desc.channel_count <= MAX_OPO_CHANNELS);
        assert!(desc.wavelength_pm >= MIN_OPO_WAVELENGTH_PM);
        assert!(desc.wavelength_pm <= MAX_OPO_WAVELENGTH_PM);
        assert!(desc.squeezing_level_cb >= MIN_SQUEEZING_LEVEL_CB);
        assert!(desc.squeezing_level_cb <= MAX_SQUEEZING_LEVEL_CB);
        assert!(desc.anti_squeezing_cb >= MIN_ANTI_SQUEEZING_CB);
        assert!(desc.anti_squeezing_cb <= MAX_ANTI_SQUEEZING_CB);
        assert!(desc.pump_power_mw >= MIN_PUMP_POWER_MW);
        assert!(desc.pump_power_mw <= MAX_PUMP_POWER_MW);
        assert!(desc.homodyne_efficiency_permille >= MIN_HOMODYNE_EFFICIENCY_PERMILLE);
        assert!(desc.homodyne_efficiency_permille <= MAX_HOMODYNE_EFFICIENCY_PERMILLE);
        assert!(desc.excess_noise_milli_snu >= MIN_EXCESS_NOISE_MILLI_SNU);
        assert!(desc.excess_noise_milli_snu <= MAX_EXCESS_NOISE_MILLI_SNU);
        assert!(desc.execution_latency_ns <= MAX_OPO_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN);

        let parsed = OpticalParametricOscillatorDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire parsing must succeed");
        assert_eq!(parsed, desc);

        prev_root = desc.latched_post_cv_qkd_state_root;
    }
}

#[test]
fn integration_stage157_optical_parametric_oscillator_16_point_tamper_matrix() {
    let alice = make_test_opo_node(0x35);
    let bob = make_test_opo_node(0x45);

    let seed_key = [0x9Fu8; 32];
    let engine = OpticalParametricOscillatorEngine::new(&seed_key);

    let cals = sample_calibration_entries(20);
    let readings = sample_telemetry_readings(20);
    let prev_root = [0x66u8; 32];

    let desc = engine
        .execute_full_opo_cv_qkd_lifecycle(
            12,
            13,
            PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
            &cals,
            &readings,
            &alice,
            &bob,
            &prev_root,
        )
        .expect("Lifecycle should succeed");

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), 240);

    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 48, 112, 215];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x69;
        let res = OpticalParametricOscillatorDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must be detected and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage157_optical_parametric_oscillator_performance_and_edge_cases() {
    let node_a = make_test_opo_node(0xA1);
    let node_b = make_test_opo_node(0xB1);

    let seed_key = [0xAAu8; 32];
    let engine = OpticalParametricOscillatorEngine::new(&seed_key);

    let cals = sample_calibration_entries(18);
    let readings = sample_telemetry_readings(18);
    let prev_root = [0x33u8; 32];

    // 1. Endpoint collision rejection
    let collision_err = engine.execute_full_opo_cv_qkd_lifecycle(
        1,
        2,
        PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
        &cals,
        &readings,
        &node_a,
        &node_a,
        &prev_root,
    );
    assert_eq!(
        collision_err,
        Err(OpticalParametricOscillatorError::EndpointCollision(
            node_a.0
        ))
    );

    // 2. Non-monotonic epoch rejection
    let epoch_err = engine.execute_full_opo_cv_qkd_lifecycle(
        4,
        4,
        PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
        &cals,
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        epoch_err,
        Err(OpticalParametricOscillatorError::NonMonotonicEpoch {
            previous: 4,
            offered: 4
        })
    );

    // 3. Unknown profile rejection
    let profile_err = engine.execute_full_opo_cv_qkd_lifecycle(
        1, 2, 77, &cals, &readings, &node_a, &node_b, &prev_root,
    );
    assert_eq!(
        profile_err,
        Err(OpticalParametricOscillatorError::UnknownProfile(77))
    );

    // 4. Empty calibration entries
    let empty_cals_err = engine.execute_full_opo_cv_qkd_lifecycle(
        1,
        2,
        PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
        &[],
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_cals_err,
        Err(OpticalParametricOscillatorError::EmptyCalibrationEntries)
    );

    // 5. Empty telemetry readings
    let empty_readings_err = engine.execute_full_opo_cv_qkd_lifecycle(
        1,
        2,
        PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
        &cals,
        &[],
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_readings_err,
        Err(OpticalParametricOscillatorError::EmptyTelemetryEntries)
    );

    // 6. Direct step 3 latency budget exceeded verification
    let (merkle_root, wavelength, power) = engine
        .execute_step1_calibrate_pump_resonance_and_cavity(
            PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
            &cals,
        )
        .expect("step 1 ok");
    let (telemetry_digest, squeezing, anti, efficiency, excess) = engine
        .execute_step2_measure_squeezed_light_quadrature(&readings)
        .expect("step 2 ok");

    let simulated_past = Instant::now() - std::time::Duration::from_millis(15);
    let latency_err = engine.execute_step3_verify_cv_qkd_entanglement_and_latch(
        1,
        2,
        PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
        wavelength,
        power,
        squeezing,
        anti,
        efficiency,
        excess,
        cals.len() as u32,
        &node_a,
        &node_b,
        &merkle_root,
        &telemetry_digest,
        &prev_root,
        simulated_past,
    );
    assert!(matches!(
        latency_err,
        Err(OpticalParametricOscillatorError::LatencyBudgetExceeded { .. })
    ));

    // 7. Merkle tree determinism with empty list
    let empty_root = OpticalParametricOscillatorEngine::compute_opo_channels_merkle_root(&[]);
    assert_eq!(empty_root, [0u8; 32]);

    // 8. Single leaf Merkle tree
    let single_cal = sample_calibration_entries(1);
    let single_root =
        OpticalParametricOscillatorEngine::compute_opo_channels_merkle_root(&single_cal);
    let mut expected_leaf = [0u8; 48];
    expected_leaf[0..4].copy_from_slice(&single_cal[0].channel_index.to_le_bytes());
    expected_leaf[4..8].copy_from_slice(&single_cal[0].optical_wavelength_pm.to_le_bytes());
    expected_leaf[8..12].copy_from_slice(&single_cal[0].cavity_finesse.to_le_bytes());
    expected_leaf[12..16].copy_from_slice(&single_cal[0].pump_power_mw.to_le_bytes());
    expected_leaf[16..48].copy_from_slice(&single_cal[0].calibration_digest);
    assert_eq!(single_root, blake3_hash(&expected_leaf));
}
