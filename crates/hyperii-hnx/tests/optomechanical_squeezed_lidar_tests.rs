#![forbid(unsafe_code)]
//! # Stage 220 Integration Tests: Deep-Space Coherent Optomechanical Squeezed Vacuum Quantum Lidar & Gravitational Perturbation Tomography Mesh Engine

use hyperii_hnx::optomechanical_squeezed_lidar::{
    make_test_osvl_node, OsvlLidarTelemetryEntry, OsvlOptomechanicalLidarDescriptor,
    OsvlOptomechanicalLidarEngine, OsvlOptomechanicalLidarError, OsvlResonatorCalibrationEntry,
    FLAG_ALL_OSVL_STAGES, MAX_OSVL_LATENCY_NS, OSVL_OPTOMECHANICAL_LIDAR_MAGIC,
    OSVL_OPTOMECHANICAL_LIDAR_VERSION, OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN,
    PROFILE_CONTINUOUS_VARIABLE_SQUEEZED_TELEMETRY, PROFILE_DEEP_SPACE_ASTROMETRIC_TOMOGRAPHY,
    PROFILE_OPTO_MECHANICAL_GRAVITATIONAL_GRADIOMETRY, PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
};

fn generate_test_calibrations(count: usize) -> Vec<OsvlResonatorCalibrationEntry> {
    (0..count)
        .map(|i| OsvlResonatorCalibrationEntry {
            resonator_id: i as u32,
            mechanical_freq_khz: 1_200 + ((i % 10) as u32) * 50,
            quality_factor_qm: 50_000 + ((i % 8) as u32) * 1_000,
            cavity_detuning_mhz: 50 + ((i % 12) as u32) * 5,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<OsvlLidarTelemetryEntry> {
    (0..count)
        .map(|i| OsvlLidarTelemetryEntry {
            beam_id: i as u32,
            squeezing_factor_scaled: 10_000 + ((i % 10) as u32) * 200,
            ranging_precision_pm: 500 + ((i % 15) as u32) * 20,
            heterodyne_efficiency_permille: 960 + ((i % 10) as u32),
        })
        .collect()
}

#[test]
fn integration_stage220_osvl_optomechanical_lidar_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
        PROFILE_OPTO_MECHANICAL_GRAVITATIONAL_GRADIOMETRY,
        PROFILE_CONTINUOUS_VARIABLE_SQUEEZED_TELEMETRY,
        PROFILE_DEEP_SPACE_ASTROMETRIC_TOMOGRAPHY,
    ];

    let mut current_epoch = 100;
    let mut engine = OsvlOptomechanicalLidarEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_osvl_node((0x10 + step_idx) as u8);
        let node_b = make_test_osvl_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_osvl_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("OSVL full lifecycle execution must succeed");

        assert_eq!(wire.len(), OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN);
        assert_eq!(&wire[0..4], &OSVL_OPTOMECHANICAL_LIDAR_MAGIC);
        assert_eq!(wire[4], OSVL_OPTOMECHANICAL_LIDAR_VERSION);
        assert_eq!(wire[5], FLAG_ALL_OSVL_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_lidar_beam_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_OSVL_LATENCY_NS);

        let decoded = OsvlOptomechanicalLidarDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage220_osvl_optomechanical_lidar_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = OsvlOptomechanicalLidarEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_osvl_node(0x31);
    let node_b = make_test_osvl_node(0x32);

    let (_desc, wire) = engine
        .execute_full_osvl_lifecycle(
            PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = OsvlOptomechanicalLidarDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = OsvlOptomechanicalLidarDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage220_osvl_optomechanical_lidar_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = OsvlOptomechanicalLidarEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_osvl_node(0x55);
    let node_b = make_test_osvl_node(0x66);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_osvl_lifecycle(
            PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        OsvlOptomechanicalLidarError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = OsvlOptomechanicalLidarEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_osvl_lifecycle(
            PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        OsvlOptomechanicalLidarError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
