#![forbid(unsafe_code)]
//! # Stage 217 Integration Tests: Superconducting 0-π Protected Qubit Coherence & Topological Hamiltonian Parity Engine

use hyperii_crypto::zero_pi_qubit::{
    make_test_zpiq_node, ZpiqHamiltonianCalibrationEntry, ZpiqParityTelemetryEntry,
    ZpiqZeroPiQubitDescriptor, ZpiqZeroPiQubitEngine, ZpiqZeroPiQubitError, FLAG_ALL_ZPIQ_STAGES,
    MAX_ZPIQ_LATENCY_NS, PROFILE_DISJOINT_WAVEFUNCTION_COHERENCE_PRESERVATION,
    PROFILE_NON_ABELIAN_BRAIDING_PARITY_VERIFICATION, PROFILE_SUPERINDUCTIVE_IMPEDANCE_MATCHING,
    PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION, ZPIQ_ZERO_PI_QUBIT_MAGIC,
    ZPIQ_ZERO_PI_QUBIT_VERSION, ZPIQ_ZERO_PI_QUBIT_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<ZpiqHamiltonianCalibrationEntry> {
    (0..count)
        .map(|i| ZpiqHamiltonianCalibrationEntry {
            qubit_id: i as u32,
            superinductance_nh: 40_000 + ((i % 20) as u32) * 500,
            josephson_energy_ej_mhz: 8_000 + ((i % 15) as u32) * 200,
            charging_energy_ec_mhz: 400 + ((i % 10) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<ZpiqParityTelemetryEntry> {
    (0..count)
        .map(|i| ZpiqParityTelemetryEntry {
            qubit_id: i as u32,
            parity_lifetime_us: 15_000 + ((i % 10) as u32) * 200,
            dephasing_exponent_scaled: 30_000 + ((i % 20) as u32) * 500,
            state_fidelity_permille: 995 + ((i % 5) as u32),
        })
        .collect()
}

#[test]
fn integration_stage217_zpiq_zero_pi_qubit_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION,
        PROFILE_DISJOINT_WAVEFUNCTION_COHERENCE_PRESERVATION,
        PROFILE_SUPERINDUCTIVE_IMPEDANCE_MATCHING,
        PROFILE_NON_ABELIAN_BRAIDING_PARITY_VERIFICATION,
    ];

    let mut current_epoch = 100;
    let mut engine = ZpiqZeroPiQubitEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_zpiq_node((0x20 + step_idx) as u8);
        let node_b = make_test_zpiq_node((0x90 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_zpiq_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("ZPIQ full lifecycle execution must succeed");

        assert_eq!(wire.len(), ZPIQ_ZERO_PI_QUBIT_WIRE_LEN);
        assert_eq!(&wire[0..4], &ZPIQ_ZERO_PI_QUBIT_MAGIC);
        assert_eq!(wire[4], ZPIQ_ZERO_PI_QUBIT_VERSION);
        assert_eq!(wire[5], FLAG_ALL_ZPIQ_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_zero_pi_qubit_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_ZPIQ_LATENCY_NS);

        let decoded = ZpiqZeroPiQubitDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage217_zpiq_zero_pi_qubit_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = ZpiqZeroPiQubitEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_zpiq_node(0x41);
    let node_b = make_test_zpiq_node(0x42);

    let (_desc, wire) = engine
        .execute_full_zpiq_lifecycle(
            PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION,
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

        let res = ZpiqZeroPiQubitDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = ZpiqZeroPiQubitDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage217_zpiq_zero_pi_qubit_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = ZpiqZeroPiQubitEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_zpiq_node(0x55);
    let node_b = make_test_zpiq_node(0x66);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_zpiq_lifecycle(
            PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        ZpiqZeroPiQubitError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = ZpiqZeroPiQubitEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_zpiq_lifecycle(
            PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        ZpiqZeroPiQubitError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
