#![forbid(unsafe_code)]
//! # Stage 189 Integration Tests: Superconducting KITW Terahertz Photon Counter Engine

use hyperii_crypto::kitw_terahertz_counter::{
    make_test_kitw_node, KitwResonatorCalibrationEntry, KitwTerahertzCounterDescriptor,
    KitwTerahertzCounterEngine, KitwTerahertzCounterError, KitwThermalizationTelemetryEntry,
    FLAG_ALL_KITW_STAGES, KITW_TERAHERTZ_COUNTER_MAGIC, KITW_TERAHERTZ_COUNTER_VERSION,
    KITW_TERAHERTZ_COUNTER_WIRE_LEN, MAX_KITW_LATENCY_NS,
    PROFILE_FREQUENCY_MULTIPLEXED_KID_SUBMILLIMETER_ARRAY,
    PROFILE_GRANULAR_ALUMINUM_HIGH_KINETIC_INDUCTANCE_DETECTOR,
    PROFILE_PHONON_TRAPPING_HOT_SPOT_CALORIMETER, PROFILE_TIN_NBTI_TRAVELING_WAVE_SUB_THZ_COUNTER,
};

fn generate_test_calibrations(count: usize) -> Vec<KitwResonatorCalibrationEntry> {
    (0..count)
        .map(|i| KitwResonatorCalibrationEntry {
            pixel_index: i as u32,
            kinetic_inductance_fraction_permille: 600 + ((i % 30) as u32) * 10,
            resonator_quality_factor_qi: 80_000 + ((i % 25) as u32) * 4_000,
            readout_probe_frequency_mhz: 3_500 + ((i % 15) as u32) * 100,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<KitwThermalizationTelemetryEntry> {
    (0..count)
        .map(|i| KitwThermalizationTelemetryEntry {
            pixel_index: i as u32,
            detection_bandwidth_ghz: 1_200 + ((i % 20) as u32) * 40,
            responsivity_radians_per_ev: 600 + ((i % 15) as u32) * 25,
            quasiparticle_recombination_us: 150 + ((i % 10) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage189_kitw_terahertz_counter_lifecycle() {
    let profiles = [
        PROFILE_TIN_NBTI_TRAVELING_WAVE_SUB_THZ_COUNTER,
        PROFILE_GRANULAR_ALUMINUM_HIGH_KINETIC_INDUCTANCE_DETECTOR,
        PROFILE_FREQUENCY_MULTIPLEXED_KID_SUBMILLIMETER_ARRAY,
        PROFILE_PHONON_TRAPPING_HOT_SPOT_CALORIMETER,
    ];

    let mut current_epoch = 100;
    let mut engine = KitwTerahertzCounterEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_kitw_node((0x10 + step_idx) as u8);
        let node_b = make_test_kitw_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_kitw_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), KITW_TERAHERTZ_COUNTER_WIRE_LEN);
        assert_eq!(desc.magic, KITW_TERAHERTZ_COUNTER_MAGIC);
        assert_eq!(desc.version, KITW_TERAHERTZ_COUNTER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_KITW_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_pixel_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_KITW_LATENCY_NS);

        let decoded = KitwTerahertzCounterDescriptor::from_wire_bytes(&wire)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage189_kitw_terahertz_counter_16_point_tamper_matrix() {
    let node_a = make_test_kitw_node(0x33);
    let node_b = make_test_kitw_node(0x77);

    let mut engine = KitwTerahertzCounterEngine::new(50);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_kitw_lifecycle(
            PROFILE_TIN_NBTI_TRAVELING_WAVE_SUB_THZ_COUNTER,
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
        12,  // Pixel count
        16,  // Kinetic inductance fraction
        20,  // Quality factor Qi
        24,  // Readout probe freq
        28,  // Detection bandwidth
        40,  // Latency
        48,  // Node A
        80,  // Node B
        208, // Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let res = KitwTerahertzCounterDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte {offset} should have failed verification"
        );
    }
}

#[test]
fn integration_stage189_kitw_terahertz_counter_edge_cases_and_conformance() {
    let node_a = make_test_kitw_node(0x44);
    let node_b = make_test_kitw_node(0x88);

    let mut engine = KitwTerahertzCounterEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Non-monotonic epoch check
    let res = engine.execute_full_kitw_lifecycle(
        PROFILE_TIN_NBTI_TRAVELING_WAVE_SUB_THZ_COUNTER,
        &calibrations,
        &telemetry,
        10, // Not > 10
        &node_a,
        &node_b,
    );
    assert!(matches!(
        res,
        Err(KitwTerahertzCounterError::NonMonotonicEpoch { .. })
    ));

    // Collision check
    let res_coll = engine.execute_full_kitw_lifecycle(
        PROFILE_TIN_NBTI_TRAVELING_WAVE_SUB_THZ_COUNTER,
        &calibrations,
        &telemetry,
        20,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res_coll.unwrap_err(),
        KitwTerahertzCounterError::EndpointIdentityCollision
    );
}
