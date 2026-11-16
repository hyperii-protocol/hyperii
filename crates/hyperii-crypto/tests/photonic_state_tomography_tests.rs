#![forbid(unsafe_code)]
//! # Stage 207 Integration Tests: Integrated Superconducting Nanowire Multi-Mode Quantum State Tomography Engine

use hyperii_crypto::photonic_state_tomography::{
    make_test_hnst_node, HnstDetectorCalibrationEntry, HnstQuantumStateTomographyDescriptor,
    HnstQuantumStateTomographyEngine, HnstQuantumStateTomographyError,
    HnstTomographyTelemetryEntry, FLAG_ALL_HNST_STAGES, HNST_QUANTUM_STATE_TOMOGRAPHY_MAGIC,
    HNST_QUANTUM_STATE_TOMOGRAPHY_VERSION, HNST_QUANTUM_STATE_TOMOGRAPHY_WIRE_LEN,
    MAX_HNST_LATENCY_NS, PROFILE_CONTINUOUS_VARIABLE_WIGNER_FUNCTION_RECONSTRUCTION,
    PROFILE_DISCRETE_MULTI_QUBIT_DENSITY_MATRIX_ESTIMATION,
    PROFILE_HIGH_DIMENSIONAL_ORBITAL_ANGULAR_MOMENTUM_TOMOGRAPHY,
    PROFILE_QUANTUM_PROCESS_TOMOGRAPHY_GATE_FIDELITY,
};

fn generate_test_calibrations(count: usize) -> Vec<HnstDetectorCalibrationEntry> {
    (0..count)
        .map(|i| HnstDetectorCalibrationEntry {
            detector_index: i as u32,
            quantum_efficiency_permille: 930 + ((i % 10) as u32) * 5,
            dark_count_rate_cps: 5 + ((i % 5) as u32),
            timing_jitter_fs: 14_000 + ((i % 15) as u32) * 200,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HnstTomographyTelemetryEntry> {
    (0..count)
        .map(|i| HnstTomographyTelemetryEntry {
            frame_index: i as u32,
            projection_basis_index: (i % 6) as u32,
            coincidence_photon_count: 1_200 + ((i % 25) as u32) * 10,
            reconstructed_state_purity_permille: 970 + ((i % 15) as u32),
        })
        .collect()
}

#[test]
fn integration_stage207_hnst_quantum_state_tomography_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_CONTINUOUS_VARIABLE_WIGNER_FUNCTION_RECONSTRUCTION,
        PROFILE_DISCRETE_MULTI_QUBIT_DENSITY_MATRIX_ESTIMATION,
        PROFILE_QUANTUM_PROCESS_TOMOGRAPHY_GATE_FIDELITY,
        PROFILE_HIGH_DIMENSIONAL_ORBITAL_ANGULAR_MOMENTUM_TOMOGRAPHY,
    ];

    let mut current_epoch = 100;
    let mut engine = HnstQuantumStateTomographyEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hnst_node((0x10 + step_idx) as u8);
        let node_b = make_test_hnst_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hnst_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HNST full lifecycle execution must succeed");

        assert_eq!(wire.len(), HNST_QUANTUM_STATE_TOMOGRAPHY_WIRE_LEN);
        assert_eq!(&wire[0..4], &HNST_QUANTUM_STATE_TOMOGRAPHY_MAGIC);
        assert_eq!(wire[4], HNST_QUANTUM_STATE_TOMOGRAPHY_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HNST_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_tomography_frame_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HNST_LATENCY_NS);

        let decoded = HnstQuantumStateTomographyDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage207_hnst_quantum_state_tomography_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HnstQuantumStateTomographyEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hnst_node(0x31);
    let node_b = make_test_hnst_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hnst_lifecycle(
            PROFILE_CONTINUOUS_VARIABLE_WIGNER_FUNCTION_RECONSTRUCTION,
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

        let res = HnstQuantumStateTomographyDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = HnstQuantumStateTomographyDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage207_hnst_quantum_state_tomography_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HnstQuantumStateTomographyEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_hnst_node(0x44);
    let node_b = make_test_hnst_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_hnst_lifecycle(
            PROFILE_CONTINUOUS_VARIABLE_WIGNER_FUNCTION_RECONSTRUCTION,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        HnstQuantumStateTomographyError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = HnstQuantumStateTomographyEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_hnst_lifecycle(
            PROFILE_CONTINUOUS_VARIABLE_WIGNER_FUNCTION_RECONSTRUCTION,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        HnstQuantumStateTomographyError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
