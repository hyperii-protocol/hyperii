#![forbid(unsafe_code)]
//! # Stage 212 Integration Tests: Multi-Aperture Coherent Spatial Diversity Receiver & Deep-Fading Mitigation Mesh Engine

use hyperii_hnx::multi_aperture_diversity::{
    make_test_macd_node, MacdApertureCalibrationEntry, MacdDiversityTelemetryEntry,
    MacdSpatialDiversityDescriptor, MacdSpatialDiversityEngine, MacdSpatialDiversityError,
    FLAG_ALL_MACD_STAGES, MACD_SPATIAL_DIVERSITY_MAGIC, MACD_SPATIAL_DIVERSITY_VERSION,
    MACD_SPATIAL_DIVERSITY_WIRE_LEN, MAX_MACD_LATENCY_NS,
    PROFILE_ADAPTIVE_PHASE_COHERENCE_EQUALIZATION, PROFILE_DEEP_TURBULENCE_FADING_MITIGATION,
    PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY, PROFILE_MULTI_COLLECTOR_PHOTONIC_ARRAY,
};

fn generate_test_calibrations(count: usize) -> Vec<MacdApertureCalibrationEntry> {
    (0..count)
        .map(|i| MacdApertureCalibrationEntry {
            aperture_id: i as u32,
            effective_area_sq_cm: 150 + ((i % 15) as u32) * 10,
            photodetector_responsivity_ma_w: 750 + ((i % 20) as u32) * 10,
            local_oscillator_coupling_permille: 900 + ((i % 10) as u32) * 8,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<MacdDiversityTelemetryEntry> {
    (0..count)
        .map(|i| MacdDiversityTelemetryEntry {
            aperture_id: i as u32,
            received_power_nanowatt: 400 + ((i % 30) as u32) * 5,
            phase_error_microrad: 80 + ((i % 20) as u32) * 4,
            snr_millidb: 14_000 + ((i % 25) as u32) * 50,
        })
        .collect()
}

#[test]
fn integration_stage212_macd_spatial_diversity_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY,
        PROFILE_DEEP_TURBULENCE_FADING_MITIGATION,
        PROFILE_MULTI_COLLECTOR_PHOTONIC_ARRAY,
        PROFILE_ADAPTIVE_PHASE_COHERENCE_EQUALIZATION,
    ];

    let mut current_epoch = 100;
    let mut engine = MacdSpatialDiversityEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_macd_node((0x10 + step_idx) as u8);
        let node_b = make_test_macd_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_macd_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("MACD full lifecycle execution must succeed");

        assert_eq!(wire.len(), MACD_SPATIAL_DIVERSITY_WIRE_LEN);
        assert_eq!(&wire[0..4], &MACD_SPATIAL_DIVERSITY_MAGIC);
        assert_eq!(wire[4], MACD_SPATIAL_DIVERSITY_VERSION);
        assert_eq!(wire[5], FLAG_ALL_MACD_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_aperture_collector_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_MACD_LATENCY_NS);

        let decoded = MacdSpatialDiversityDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage212_macd_spatial_diversity_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = MacdSpatialDiversityEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_macd_node(0x31);
    let node_b = make_test_macd_node(0x32);

    let (_desc, wire) = engine
        .execute_full_macd_lifecycle(
            PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY,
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

        let res = MacdSpatialDiversityDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = MacdSpatialDiversityDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage212_macd_spatial_diversity_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = MacdSpatialDiversityEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_macd_node(0x44);
    let node_b = make_test_macd_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_macd_lifecycle(
            PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        MacdSpatialDiversityError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = MacdSpatialDiversityEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_macd_lifecycle(
            PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        MacdSpatialDiversityError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
