#![forbid(unsafe_code)]
//! # Stage 198 Integration Tests: High-Dynamic-Range Fiber-Optic Brillouin Optical Frequency-Domain Analysis (BOFDA) Distributed Sub-Centimeter Sensing Mesh Engine

use hyperii_hnx::bofda_sensing::{
    make_test_hbof_node, HbofBofdaCalibrationEntry, HbofBofdaDescriptor, HbofBofdaEngine,
    HbofBofdaError, HbofTransferFunctionTelemetryEntry, FLAG_ALL_HBOF_STAGES, HBOF_BOFDA_MAGIC,
    HBOF_BOFDA_VERSION, HBOF_BOFDA_WIRE_LEN, MAX_HBOF_LATENCY_NS,
    PROFILE_HIGH_DYNAMIC_RANGE_TEMPERATURE_STRAIN_DISCRIMINATOR,
    PROFILE_LONG_RANGE_COMPLEX_TRANSFER_FUNCTION_BOFDA_MESH,
    PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
    PROFILE_ULTRAFAST_VECTOR_NETWORK_ANALYZER_BRILLOUIN_PROFILER,
};

fn generate_test_calibrations(count: usize) -> Vec<HbofBofdaCalibrationEntry> {
    (0..count)
        .map(|i| HbofBofdaCalibrationEntry {
            section_index: i as u32,
            baseband_modulation_bandwidth_mhz: 300 + ((i % 25) as u32) * 50,
            sub_centimeter_spatial_resolution_mm: 5 + ((i % 20) as u32) * 2,
            sensing_distance_meters: 1_500 + ((i % 15) as u32) * 500,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HbofTransferFunctionTelemetryEntry> {
    (0..count)
        .map(|i| HbofTransferFunctionTelemetryEntry {
            section_index: i as u32,
            brillouin_frequency_shift_mhz: 10_500 + ((i % 20) as u32) * 50,
            temperature_resolution_scaled_m_k: 80 + ((i % 15) as u32) * 20,
            dynamic_range_cb: 3_200 + ((i % 25) as u32) * 80,
        })
        .collect()
}

#[test]
fn integration_stage198_hbof_bofda_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
        PROFILE_LONG_RANGE_COMPLEX_TRANSFER_FUNCTION_BOFDA_MESH,
        PROFILE_HIGH_DYNAMIC_RANGE_TEMPERATURE_STRAIN_DISCRIMINATOR,
        PROFILE_ULTRAFAST_VECTOR_NETWORK_ANALYZER_BRILLOUIN_PROFILER,
    ];

    let mut current_epoch = 100;
    let mut engine = HbofBofdaEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hbof_node((0x10 + step_idx) as u8);
        let node_b = make_test_hbof_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hbof_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HBOF full lifecycle execution must succeed");

        assert_eq!(wire.len(), HBOF_BOFDA_WIRE_LEN);
        assert_eq!(&wire[0..4], &HBOF_BOFDA_MAGIC);
        assert_eq!(wire[4], HBOF_BOFDA_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HBOF_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_fiber_section_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HBOF_LATENCY_NS);

        let decoded = HbofBofdaDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage198_hbof_bofda_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HbofBofdaEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hbof_node(0x31);
    let node_b = make_test_hbof_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hbof_lifecycle(
            PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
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

        let res = HbofBofdaDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let key_tamper_res = HbofBofdaDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(matches!(
        key_tamper_res,
        Err(HbofBofdaError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage198_hbof_bofda_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HbofBofdaEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(12);
    let telemetry = generate_test_telemetry(12);
    let node_a = make_test_hbof_node(0x41);
    let node_b = make_test_hbof_node(0x42);

    // Non-monotonic epoch rejection
    assert!(matches!(
        engine.execute_full_hbof_lifecycle(
            PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
            &calibrations,
            &telemetry,
            50,
            &node_a,
            &node_b,
        ),
        Err(HbofBofdaError::NonMonotonicEpoch { .. })
    ));

    // Endpoint identity collision
    assert!(matches!(
        engine.execute_full_hbof_lifecycle(
            PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        ),
        Err(HbofBofdaError::EndpointIdentityCollision)
    ));

    // Invalid profile ID
    assert!(matches!(
        engine.execute_full_hbof_lifecycle(0, &calibrations, &telemetry, 52, &node_a, &node_b,),
        Err(HbofBofdaError::InvalidProfileId { .. })
    ));

    // Empty calibrations
    assert!(matches!(
        engine.execute_full_hbof_lifecycle(
            PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
            &[],
            &telemetry,
            53,
            &node_a,
            &node_b,
        ),
        Err(HbofBofdaError::EmptyCalibrationEntries)
    ));

    // Empty telemetry
    assert!(matches!(
        engine.execute_full_hbof_lifecycle(
            PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
            &calibrations,
            &[],
            54,
            &node_a,
            &node_b,
        ),
        Err(HbofBofdaError::EmptyTelemetryEntries)
    ));
}
