#![forbid(unsafe_code)]
//! # Stage 211 Integration Tests: Superconducting Flux Qubit Quantum Annealer & Adiabatic Optimization Engine

use hyperii_crypto::flux_qubit_annealer::{
    make_test_sfaq_node, SfaqAnnealingTelemetryEntry, SfaqHamiltonianCalibrationEntry,
    SfaqQuantumAnnealerDescriptor, SfaqQuantumAnnealerEngine, SfaqQuantumAnnealerError,
    FLAG_ALL_SFAQ_STAGES, MAX_SFAQ_LATENCY_NS, PROFILE_CHIMERA_GRAPH_EMBEDDED_ANNEALING_TOPOLOGY,
    PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER,
    PROFILE_QUANTUM_HAMILTONIAN_GROUND_STATE_VERIFICATION,
    PROFILE_TRANSVERSE_FIELD_REVERSE_ANNEALING_QUENCH, SFAQ_QUANTUM_ANNEALER_MAGIC,
    SFAQ_QUANTUM_ANNEALER_VERSION, SFAQ_QUANTUM_ANNEALER_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<SfaqHamiltonianCalibrationEntry> {
    (0..count)
        .map(|i| SfaqHamiltonianCalibrationEntry {
            qubit_id: i as u32,
            bias_field_microtesla: 100 + ((i % 20) as u32) * 5,
            tunneling_delta_mhz: 4_000 + ((i % 15) as u32) * 100,
            coupling_j_strength_ratio_scaled: 400 + ((i % 10) as u32) * 20,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SfaqAnnealingTelemetryEntry> {
    (0..count)
        .map(|i| SfaqAnnealingTelemetryEntry {
            qubit_id: i as u32,
            spin_polarization_permille: 900 + ((i % 25) as u32) * 3,
            quench_rate_mhz_per_us: 8_000 + ((i % 20) as u32) * 50,
            ground_state_fidelity_permille: 950 + ((i % 10) as u32) * 4,
        })
        .collect()
}

#[test]
fn integration_stage211_sfaq_quantum_annealer_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER,
        PROFILE_CHIMERA_GRAPH_EMBEDDED_ANNEALING_TOPOLOGY,
        PROFILE_TRANSVERSE_FIELD_REVERSE_ANNEALING_QUENCH,
        PROFILE_QUANTUM_HAMILTONIAN_GROUND_STATE_VERIFICATION,
    ];

    let mut current_epoch = 100;
    let mut engine = SfaqQuantumAnnealerEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_sfaq_node((0x10 + step_idx) as u8);
        let node_b = make_test_sfaq_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_sfaq_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("SFAQ full lifecycle execution must succeed");

        assert_eq!(wire.len(), SFAQ_QUANTUM_ANNEALER_WIRE_LEN);
        assert_eq!(&wire[0..4], &SFAQ_QUANTUM_ANNEALER_MAGIC);
        assert_eq!(wire[4], SFAQ_QUANTUM_ANNEALER_VERSION);
        assert_eq!(wire[5], FLAG_ALL_SFAQ_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_flux_qubit_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_SFAQ_LATENCY_NS);

        let decoded = SfaqQuantumAnnealerDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage211_sfaq_quantum_annealer_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SfaqQuantumAnnealerEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_sfaq_node(0x31);
    let node_b = make_test_sfaq_node(0x32);

    let (_desc, wire) = engine
        .execute_full_sfaq_lifecycle(
            PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER,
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

        let res = SfaqQuantumAnnealerDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = SfaqQuantumAnnealerDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage211_sfaq_quantum_annealer_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SfaqQuantumAnnealerEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_sfaq_node(0x44);
    let node_b = make_test_sfaq_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_sfaq_lifecycle(
            PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        SfaqQuantumAnnealerError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = SfaqQuantumAnnealerEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_sfaq_lifecycle(
            PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        SfaqQuantumAnnealerError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
