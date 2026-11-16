#![forbid(unsafe_code)]
//! # Stage 202 Integration Tests: Ultra-Long-Baseline Optical Fiber Coherent Frequency Dissemination & Sub-Femtosecond Time-Transfer Mesh Engine

use hyperii_hnx::optical_frequency_dissemination::{
    make_test_hoft_node, HoftDisseminationDescriptor, HoftDisseminationEngine,
    HoftDisseminationError, HoftDisseminationTelemetryEntry, HoftFiberSpanCalibrationEntry,
    FLAG_ALL_HOFT_STAGES, HOFT_DISSEMINATION_MAGIC, HOFT_DISSEMINATION_VERSION,
    HOFT_DISSEMINATION_WIRE_LEN, MAX_HOFT_LATENCY_NS,
    PROFILE_CASCADED_BRILLOUIN_AMPLIFIED_TIME_TRANSFER_CHAIN,
    PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
    PROFILE_METROPOLITAN_TWO_WAY_OPTICAL_TIME_INTERVAL_NETWORK,
    PROFILE_SUBSEA_INTERCONTINENTAL_COHERENT_OPTICAL_FREQUENCY_MESH,
};

fn generate_test_calibrations(count: usize) -> Vec<HoftFiberSpanCalibrationEntry> {
    (0..count)
        .map(|i| HoftFiberSpanCalibrationEntry {
            span_index: i as u32,
            fiber_reach_km: 100 + ((i % 40) as u32) * 20,
            phase_noise_rejection_cb: 3_800 + ((i % 25) as u32) * 110,
            fractional_frequency_stability_exponent: 17 + ((i % 4) as u32),
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HoftDisseminationTelemetryEntry> {
    (0..count)
        .map(|i| HoftDisseminationTelemetryEntry {
            span_index: i as u32,
            two_way_timing_jitter_femtoseconds: 40 + ((i % 20) as u32) * 20,
            doppler_cancellation_bandwidth_hz: 600 + ((i % 30) as u32) * 90,
            optical_carrier_frequency_thz_scaled: 193_450 + ((i % 10) as u32) * 40,
        })
        .collect()
}

#[test]
fn integration_stage202_hoft_dissemination_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
        PROFILE_SUBSEA_INTERCONTINENTAL_COHERENT_OPTICAL_FREQUENCY_MESH,
        PROFILE_CASCADED_BRILLOUIN_AMPLIFIED_TIME_TRANSFER_CHAIN,
        PROFILE_METROPOLITAN_TWO_WAY_OPTICAL_TIME_INTERVAL_NETWORK,
    ];

    let mut current_epoch = 200;
    let mut engine = HoftDisseminationEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hoft_node((0x20 + step_idx) as u8);
        let node_b = make_test_hoft_node((0xA0 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(24);
        let telemetry = generate_test_telemetry(24);

        let (desc, wire) = engine
            .execute_full_hoft_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HOFT full lifecycle execution must succeed");

        assert_eq!(wire.len(), HOFT_DISSEMINATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HOFT_DISSEMINATION_MAGIC);
        assert_eq!(wire[4], HOFT_DISSEMINATION_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HOFT_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_fiber_span_count, 24);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HOFT_LATENCY_NS);

        let decoded = HoftDisseminationDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage202_hoft_dissemination_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HoftDisseminationEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hoft_node(0x51);
    let node_b = make_test_hoft_node(0x52);

    let (_desc, wire) = engine
        .execute_full_hoft_lifecycle(
            PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = HoftDisseminationDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let key_tamper_res = HoftDisseminationDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(matches!(
        key_tamper_res,
        Err(HoftDisseminationError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage202_hoft_dissemination_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HoftDisseminationEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(12);
    let telemetry = generate_test_telemetry(12);
    let node_a = make_test_hoft_node(0x61);
    let node_b = make_test_hoft_node(0x62);

    // Non-monotonic epoch rejection
    assert!(matches!(
        engine.execute_full_hoft_lifecycle(
            PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            &calibrations,
            &telemetry,
            50,
            &node_a,
            &node_b,
        ),
        Err(HoftDisseminationError::NonMonotonicEpoch { .. })
    ));

    // Endpoint identity collision
    assert!(matches!(
        engine.execute_full_hoft_lifecycle(
            PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        ),
        Err(HoftDisseminationError::EndpointIdentityCollision)
    ));

    // Invalid profile ID
    assert!(matches!(
        engine.execute_full_hoft_lifecycle(0, &calibrations, &telemetry, 52, &node_a, &node_b,),
        Err(HoftDisseminationError::InvalidProfileId { .. })
    ));

    // Empty calibrations
    assert!(matches!(
        engine.execute_full_hoft_lifecycle(
            PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            &[],
            &telemetry,
            53,
            &node_a,
            &node_b,
        ),
        Err(HoftDisseminationError::EmptyCalibrationEntries)
    ));

    // Empty telemetry
    assert!(matches!(
        engine.execute_full_hoft_lifecycle(
            PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            &calibrations,
            &[],
            54,
            &node_a,
            &node_b,
        ),
        Err(HoftDisseminationError::EmptyTelemetryEntries)
    ));
}
