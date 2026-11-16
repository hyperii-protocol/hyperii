#![forbid(unsafe_code)]
//! # Stage 206 Integration Tests: Trans-Atmospheric Stratospheric Lidar & Space-Ground Turbulent Diversity Mesh Engine

use hyperii_hnx::stratospheric_lidar_diversity::{
    make_test_hsld_node, HsldLidarTelemetryEntry, HsldStratosphericLidarDescriptor,
    HsldStratosphericLidarEngine, HsldStratosphericLidarError, HsldTransmitterCalibrationEntry,
    FLAG_ALL_HSLD_STAGES, HSLD_STRATOSPHERIC_LIDAR_MAGIC, HSLD_STRATOSPHERIC_LIDAR_VERSION,
    HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN, MAX_HSLD_LATENCY_NS,
    PROFILE_COGNITIVE_CLOUD_AVOIDANCE_SITE_HANDOVER_CHAIN,
    PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH,
    PROFILE_QUANTUM_DOWNLINK_SCINTILLATION_PRE_COMPENSATION,
    PROFILE_STRATOSPHERIC_HAPS_RELAY_AEROSOL_SOUNDING,
};

fn generate_test_calibrations(count: usize) -> Vec<HsldTransmitterCalibrationEntry> {
    (0..count)
        .map(|i| HsldTransmitterCalibrationEntry {
            channel_index: i as u32,
            laser_wavelength_nm: 1064 + ((i % 10) as u32) * 50,
            pulse_repetition_rate_khz: 100 + ((i % 20) as u32) * 10,
            beam_divergence_microrad: 20 + ((i % 15) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HsldLidarTelemetryEntry> {
    (0..count)
        .map(|i| HsldLidarTelemetryEntry {
            channel_index: i as u32,
            altitude_bin_meters: 10_000 + ((i % 30) as u32) * 1_000,
            measured_fried_r0_mm: 120 + ((i % 20) as u32) * 10,
            measured_rytov_variance_micro: 800 + ((i % 15) as u32) * 50,
        })
        .collect()
}

#[test]
fn integration_stage206_hsld_stratospheric_lidar_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH,
        PROFILE_STRATOSPHERIC_HAPS_RELAY_AEROSOL_SOUNDING,
        PROFILE_QUANTUM_DOWNLINK_SCINTILLATION_PRE_COMPENSATION,
        PROFILE_COGNITIVE_CLOUD_AVOIDANCE_SITE_HANDOVER_CHAIN,
    ];

    let mut current_epoch = 100;
    let mut engine = HsldStratosphericLidarEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hsld_node((0x10 + step_idx) as u8);
        let node_b = make_test_hsld_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hsld_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HSLD full lifecycle execution must succeed");

        assert_eq!(wire.len(), HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN);
        assert_eq!(&wire[0..4], &HSLD_STRATOSPHERIC_LIDAR_MAGIC);
        assert_eq!(wire[4], HSLD_STRATOSPHERIC_LIDAR_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HSLD_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_lidar_profile_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HSLD_LATENCY_NS);

        let decoded = HsldStratosphericLidarDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage206_hsld_stratospheric_lidar_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HsldStratosphericLidarEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hsld_node(0x31);
    let node_b = make_test_hsld_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hsld_lifecycle(
            PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH,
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

        let res = HsldStratosphericLidarDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = HsldStratosphericLidarDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage206_hsld_stratospheric_lidar_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HsldStratosphericLidarEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_hsld_node(0x44);
    let node_b = make_test_hsld_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_hsld_lifecycle(
            PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        HsldStratosphericLidarError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = HsldStratosphericLidarEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_hsld_lifecycle(
            PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        HsldStratosphericLidarError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
