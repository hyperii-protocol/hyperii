#![forbid(unsafe_code)]
//! # Stage 216 Integration Tests: Planetary Atmospheric Density Profile & Trans-Ionospheric Optical Turbulence Tomography Mesh Engine

use hyperii_hnx::atmospheric_density_tomography::{
    make_test_padt_node, PadtLayerCalibrationEntry, PadtTomographyTelemetryEntry,
    PadtTurbulenceTomographyDescriptor, PadtTurbulenceTomographyEngine,
    PadtTurbulenceTomographyError, FLAG_ALL_PADT_STAGES, MAX_PADT_LATENCY_NS,
    PADT_TURBULENCE_TOMOGRAPHY_MAGIC, PADT_TURBULENCE_TOMOGRAPHY_VERSION,
    PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN, PROFILE_MULTI_CONJUGATE_ADAPTIVE_OPTICS_LAYER_PROFILING,
    PROFILE_STRATOSPHERIC_AEROSOL_DENSITY_RECONSTRUCTION,
    PROFILE_TOTAL_ELECTRON_CONTENT_IONOSPHERIC_TOMOGRAPHY,
    PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY,
};

fn generate_test_calibrations(count: usize) -> Vec<PadtLayerCalibrationEntry> {
    (0..count)
        .map(|i| PadtLayerCalibrationEntry {
            layer_id: i as u32,
            altitude_meters: 1_000 + ((i % 20) as u32) * 1_000,
            refractive_index_cn2_scaled: 500 + ((i % 15) as u32) * 50,
            wind_velocity_cm_per_sec: 1_500 + ((i % 25) as u32) * 100,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<PadtTomographyTelemetryEntry> {
    (0..count)
        .map(|i| PadtTomographyTelemetryEntry {
            layer_id: i as u32,
            fried_parameter_cm: 20 + ((i % 10) as u32) * 2,
            greenwood_freq_hz: 120 + ((i % 20) as u32) * 5,
            reconstruction_rmse_permille: 15 + ((i % 8) as u32),
        })
        .collect()
}

#[test]
fn integration_stage216_padt_turbulence_tomography_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY,
        PROFILE_MULTI_CONJUGATE_ADAPTIVE_OPTICS_LAYER_PROFILING,
        PROFILE_TOTAL_ELECTRON_CONTENT_IONOSPHERIC_TOMOGRAPHY,
        PROFILE_STRATOSPHERIC_AEROSOL_DENSITY_RECONSTRUCTION,
    ];

    let mut current_epoch = 100;
    let mut engine = PadtTurbulenceTomographyEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_padt_node((0x10 + step_idx) as u8);
        let node_b = make_test_padt_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_padt_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("PADT full lifecycle execution must succeed");

        assert_eq!(wire.len(), PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN);
        assert_eq!(&wire[0..4], &PADT_TURBULENCE_TOMOGRAPHY_MAGIC);
        assert_eq!(wire[4], PADT_TURBULENCE_TOMOGRAPHY_VERSION);
        assert_eq!(wire[5], FLAG_ALL_PADT_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_atmospheric_layer_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_PADT_LATENCY_NS);

        let decoded = PadtTurbulenceTomographyDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage216_padt_turbulence_tomography_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = PadtTurbulenceTomographyEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_padt_node(0x31);
    let node_b = make_test_padt_node(0x32);

    let (_desc, wire) = engine
        .execute_full_padt_lifecycle(
            PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY,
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

        let res = PadtTurbulenceTomographyDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = PadtTurbulenceTomographyDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage216_padt_turbulence_tomography_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = PadtTurbulenceTomographyEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_padt_node(0x44);
    let node_b = make_test_padt_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_padt_lifecycle(
            PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        PadtTurbulenceTomographyError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = PadtTurbulenceTomographyEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_padt_lifecycle(
            PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        PadtTurbulenceTomographyError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
