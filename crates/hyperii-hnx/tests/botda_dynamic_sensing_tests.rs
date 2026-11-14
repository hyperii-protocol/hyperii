#![forbid(unsafe_code)]
//! # Stage 190 Integration Tests: Brillouin Optical Time-Domain Analysis (BOTDA) Engine

use hyperii_hnx::botda_dynamic_sensing::{
    make_test_botda_node, BotdaBrillouinGainTelemetryEntry, BotdaDynamicSensingDescriptor,
    BotdaDynamicSensingEngine, BotdaDynamicSensingError, BotdaOpticalLoopCalibrationEntry,
    BOTDA_DYNAMIC_SENSING_MAGIC, BOTDA_DYNAMIC_SENSING_VERSION, BOTDA_DYNAMIC_SENSING_WIRE_LEN,
    FLAG_ALL_BOTDA_STAGES, MAX_BOTDA_LATENCY_NS,
    PROFILE_DIFFERENTIAL_PUMP_PULSE_SUB_METER_RESOLUTION_BOTDA,
    PROFILE_HIGH_SAMPLING_RATE_DYNAMIC_STRAIN_BOTDA,
    PROFILE_PHASE_CODED_LONG_RANGE_BRILLOUIN_AMPLIFICATION_BOTDA,
    PROFILE_SUBSEA_INTERCONTINENTAL_CABLE_SEISMIC_BOTDA,
};

fn generate_test_calibrations(count: usize) -> Vec<BotdaOpticalLoopCalibrationEntry> {
    (0..count)
        .map(|i| BotdaOpticalLoopCalibrationEntry {
            section_index: i as u32,
            fiber_length_meters: 600 + ((i % 50) as u32) * 20,
            brillouin_frequency_shift_mhz: 10_800 + ((i % 20) as u32) * 5,
            pump_probe_offset_mhz: 10_800 + ((i % 15) as u32) * 5,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<BotdaBrillouinGainTelemetryEntry> {
    (0..count)
        .map(|i| BotdaBrillouinGainTelemetryEntry {
            section_index: i as u32,
            gain_spectrum_fwhm_mhz: 32 + ((i % 20) as u32),
            measured_strain_microstrain: 1_250 + ((i % 50) as u32) * 10,
            strain_uncertainty_microstrain: 6 + ((i % 10) as u32),
        })
        .collect()
}

#[test]
fn integration_stage190_botda_dynamic_sensing_lifecycle() {
    let profiles = [
        PROFILE_HIGH_SAMPLING_RATE_DYNAMIC_STRAIN_BOTDA,
        PROFILE_SUBSEA_INTERCONTINENTAL_CABLE_SEISMIC_BOTDA,
        PROFILE_DIFFERENTIAL_PUMP_PULSE_SUB_METER_RESOLUTION_BOTDA,
        PROFILE_PHASE_CODED_LONG_RANGE_BRILLOUIN_AMPLIFICATION_BOTDA,
    ];

    let mut current_epoch = 100;
    let mut engine = BotdaDynamicSensingEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_botda_node((0x10 + step_idx) as u8);
        let node_b = make_test_botda_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_botda_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), BOTDA_DYNAMIC_SENSING_WIRE_LEN);
        assert_eq!(desc.magic, BOTDA_DYNAMIC_SENSING_MAGIC);
        assert_eq!(desc.version, BOTDA_DYNAMIC_SENSING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_BOTDA_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_section_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_BOTDA_LATENCY_NS);

        let decoded =
            BotdaDynamicSensingDescriptor::from_wire_bytes(&wire).expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage190_botda_dynamic_sensing_16_point_tamper_matrix() {
    let node_a = make_test_botda_node(0x33);
    let node_b = make_test_botda_node(0x77);

    let mut engine = BotdaDynamicSensingEngine::new(50);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_botda_lifecycle(
            PROFILE_HIGH_SAMPLING_RATE_DYNAMIC_STRAIN_BOTDA,
            &calibrations,
            &telemetry,
            60,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution failed");

    // 16 tamper points across distinct semantic regions
    let tamper_offsets = [
        0, 1, 3,   // Magic
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Section count
        16,  // Fiber length
        20,  // BFS
        24,  // Pump probe offset
        28,  // Gain FWHM
        40,  // Latency
        48,  // Node A
        80,  // Node B
        208, // Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let res = BotdaDynamicSensingDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte {offset} should have failed verification"
        );
    }
}

#[test]
fn integration_stage190_botda_dynamic_sensing_edge_cases_and_conformance() {
    let node_a = make_test_botda_node(0x44);
    let node_b = make_test_botda_node(0x88);

    let mut engine = BotdaDynamicSensingEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Non-monotonic epoch check
    let res = engine.execute_full_botda_lifecycle(
        PROFILE_HIGH_SAMPLING_RATE_DYNAMIC_STRAIN_BOTDA,
        &calibrations,
        &telemetry,
        10, // Not > 10
        &node_a,
        &node_b,
    );
    assert!(matches!(
        res,
        Err(BotdaDynamicSensingError::NonMonotonicEpoch { .. })
    ));

    // Collision check
    let res_coll = engine.execute_full_botda_lifecycle(
        PROFILE_HIGH_SAMPLING_RATE_DYNAMIC_STRAIN_BOTDA,
        &calibrations,
        &telemetry,
        20,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res_coll.unwrap_err(),
        BotdaDynamicSensingError::EndpointIdentityCollision
    );
}
