#![forbid(unsafe_code)]
//! Integration tests for Stage 166: Ultra-Low-Loss Cryogenic Sub-Kelvin Josephson Parametric Amplification & Squeezed Vacuum Synthesizer Mesh Engine.

use std::time::Instant;

use hyperii_hnx::{
    make_test_jpa_node, JosephsonParametricAmplifierDescriptor, JosephsonParametricAmplifierEngine,
    JosephsonParametricAmplifierError, JpaResonatorCalibrationEntry, JpaSqueezingTelemetryEntry,
    FLAG_ALL_JPA_STAGES, JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC,
    JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN, MAX_JPA_LATENCY_NS, MIN_JPA_JUNCTION_COUNT,
    MIN_JPA_PUMP_FREQUENCY_MHZ, PROFILE_DUAL_PUMP_WIDEBAND_SQUEEZED_VACUUM_SOURCE,
    PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA, PROFILE_SNAIL_PARAMETRIC_AMPLIFIER_KERR_FREE,
    PROFILE_TRAVELING_WAVE_PARAMETRIC_AMPLIFIER_JTWPA,
};

fn sample_calibrations(count: usize) -> Vec<JpaResonatorCalibrationEntry> {
    (0..count)
        .map(|i| JpaResonatorCalibrationEntry {
            junction_index: i as u32,
            pump_frequency_mhz: 10_000 + ((i as u32 % 20) * 100),
            gain_centidb: 1_800 + ((i as u32 % 15) * 20),
            instantaneous_bandwidth_mhz: 80 + ((i as u32 % 10) * 5),
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<JpaSqueezingTelemetryEntry> {
    (0..count)
        .map(|i| JpaSqueezingTelemetryEntry {
            junction_index: i as u32,
            squeezing_level_centidb: 1_100 + ((i as u32 % 15) * 30),
            operating_temp_mk: 12 + (i as u32 % 10),
            quantum_efficiency_permille: 950 + ((i as u32 % 10) * 4),
        })
        .collect()
}

#[test]
fn integration_stage166_jpa_lifecycle() {
    let source_node = make_test_jpa_node(0x11);
    let target_node = make_test_jpa_node(0x22);

    let seed_key = [0x6Fu8; 32];
    let engine = JosephsonParametricAmplifierEngine::new(&seed_key);

    let profiles = [
        PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
        PROFILE_TRAVELING_WAVE_PARAMETRIC_AMPLIFIER_JTWPA,
        PROFILE_SNAIL_PARAMETRIC_AMPLIFIER_KERR_FREE,
        PROFILE_DUAL_PUMP_WIDEBAND_SQUEEZED_VACUUM_SOURCE,
    ];

    let mut prev_root = [0x5Bu8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibrations(32);
        let (merkle, mean_pump, mean_gain, mean_bw) = engine
            .execute_step1_calibrate_jpa_resonator(profile, &cals)
            .expect("Step 1 must succeed");
        assert_ne!(merkle, [0u8; 32]);

        let telemetry = sample_telemetry(32);
        let (digest, mean_sq, mean_temp, mean_eff) = engine
            .execute_step2_measure_squeezing_and_gain(&telemetry)
            .expect("Step 2 must succeed");
        assert_ne!(digest, [0u8; 32]);

        let start_time = Instant::now();
        let desc = engine
            .execute_step3_verify_jpa_state_and_latch(
                epoch - 1,
                epoch,
                profile,
                source_node,
                target_node,
                32,
                mean_pump,
                mean_gain,
                mean_bw,
                mean_sq,
                mean_temp,
                mean_eff,
                merkle,
                digest,
                prev_root,
                start_time,
            )
            .expect("Step 3 must succeed");

        assert_eq!(desc.magic, JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.flags, FLAG_ALL_JPA_STAGES);
        assert!(desc.execution_latency_ns <= MAX_JPA_LATENCY_NS);

        let wire_bytes = desc.to_bytes();
        assert_eq!(wire_bytes.len(), JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN);

        let parsed =
            JosephsonParametricAmplifierDescriptor::from_bytes(&wire_bytes, engine.mac_key())
                .expect("Wire roundtrip must succeed");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_state_root;
    }
}

#[test]
fn integration_stage166_jpa_16_point_tamper_matrix() {
    let source_node = make_test_jpa_node(0x33);
    let target_node = make_test_jpa_node(0x44);

    let seed_key = [0x7Eu8; 32];
    let engine = JosephsonParametricAmplifierEngine::new(&seed_key);

    let cals = sample_calibrations(16);
    let (merkle, pump, gain, bw) = engine
        .execute_step1_calibrate_jpa_resonator(PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA, &cals)
        .unwrap();

    let telemetry = sample_telemetry(16);
    let (digest, sq, temp, eff) = engine
        .execute_step2_measure_squeezing_and_gain(&telemetry)
        .unwrap();

    let desc = engine
        .execute_step3_verify_jpa_state_and_latch(
            1,
            2,
            PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
            source_node,
            target_node,
            16,
            pump,
            gain,
            bw,
            sq,
            temp,
            eff,
            merkle,
            digest,
            [0x66u8; 32],
            Instant::now(),
        )
        .unwrap();

    let canonical = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic [0..4]
        4,   // Version
        5,   // Flags
        6,   // Profile ID [6..8]
        8,   // Epoch [8..12]
        12,  // Junction count [12..16]
        16,  // Pump frequency [16..20]
        20,  // Gain [20..24]
        24,  // Bandwidth [24..28]
        28,  // Squeezing level [28..32]
        32,  // Operating temp [32..36]
        36,  // Quantum efficiency [36..40]
        48,  // Tx master identity [48..80]
        80,  // Rx target identity [80..112]
        112, // Merkle root [112..144]
        176, // State root [176..208]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical;
        corrupted[offset] ^= 0xAA;
        assert!(
            JosephsonParametricAmplifierDescriptor::from_bytes(&corrupted, engine.mac_key())
                .is_err(),
            "Tamper offset {} must be caught and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage166_jpa_edge_cases_and_conformance() {
    let source_node = make_test_jpa_node(0x55);
    let target_node = make_test_jpa_node(0x66);

    let seed_key = [0x8Fu8; 32];
    let engine = JosephsonParametricAmplifierEngine::new(&seed_key);

    // 1. Boundary check: Minimum junction count
    let min_cals = sample_calibrations(MIN_JPA_JUNCTION_COUNT as usize);
    let (min_merkle, _, _, _) = engine
        .execute_step1_calibrate_jpa_resonator(PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA, &min_cals)
        .expect("Min junction count must be valid");
    assert_ne!(min_merkle, [0u8; 32]);

    // 2. Reject unknown profile
    assert!(matches!(
        engine.execute_step1_calibrate_jpa_resonator(999, &min_cals),
        Err(JosephsonParametricAmplifierError::UnknownProfile(999))
    ));

    // 3. Reject below min pump frequency (< 2,000 MHz)
    let invalid_cals = vec![
        JpaResonatorCalibrationEntry {
            junction_index: 0,
            pump_frequency_mhz: MIN_JPA_PUMP_FREQUENCY_MHZ - 1,
            gain_centidb: 1500,
            instantaneous_bandwidth_mhz: 50,
        };
        1
    ];
    assert!(matches!(
        engine.execute_step1_calibrate_jpa_resonator(
            PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
            &invalid_cals
        ),
        Err(JosephsonParametricAmplifierError::InvalidPumpFrequency { .. })
    ));

    // 4. Reject endpoint collision
    let telemetry = sample_telemetry(1);
    let (digest, sq, temp, eff) = engine
        .execute_step2_measure_squeezing_and_gain(&telemetry)
        .unwrap();

    assert!(matches!(
        engine.execute_step3_verify_jpa_state_and_latch(
            1,
            2,
            PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
            source_node,
            source_node, // Same node
            1,
            10_000,
            1500,
            50,
            sq,
            temp,
            eff,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(JosephsonParametricAmplifierError::EndpointCollision(_))
    ));

    // 5. Reject non-monotonic epoch
    assert!(matches!(
        engine.execute_step3_verify_jpa_state_and_latch(
            10,
            9, // Non-monotonic
            PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
            source_node,
            target_node,
            1,
            10_000,
            1500,
            50,
            sq,
            temp,
            eff,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(JosephsonParametricAmplifierError::NonMonotonicEpoch { .. })
    ));
}
