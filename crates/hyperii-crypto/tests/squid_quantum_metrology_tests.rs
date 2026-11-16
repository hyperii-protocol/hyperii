#![forbid(unsafe_code)]
//! # Stage 215 Integration Tests: Superconducting SQUID-Based Quantum Metrology & Dual-Josephson Voltage Standard Engine

use hyperii_crypto::squid_quantum_metrology::{
    make_test_sqms_node, SqmsJunctionCalibrationEntry, SqmsMetrologyTelemetryEntry,
    SqmsQuantumMetrologyDescriptor, SqmsQuantumMetrologyEngine, SqmsQuantumMetrologyError,
    FLAG_ALL_SQMS_STAGES, MAX_SQMS_LATENCY_NS, PROFILE_CRYOGENIC_METROLOGICAL_COMPARATOR_BRIDGE,
    PROFILE_FLUX_QUANTUM_NOISE_CALIBRATION, PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD,
    PROFILE_QUANTUM_HALL_RESISTANCE_STANDARD, SQMS_QUANTUM_METROLOGY_MAGIC,
    SQMS_QUANTUM_METROLOGY_VERSION, SQMS_QUANTUM_METROLOGY_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<SqmsJunctionCalibrationEntry> {
    (0..count)
        .map(|i| SqmsJunctionCalibrationEntry {
            junction_id: i as u32,
            critical_current_nanoamp: 10_000 + ((i % 50) as u32) * 100,
            normal_state_resistance_mohm: 1_000 + ((i % 25) as u32) * 50,
            plasma_frequency_mhz: 5_000 + ((i % 20) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SqmsMetrologyTelemetryEntry> {
    (0..count)
        .map(|i| SqmsMetrologyTelemetryEntry {
            junction_id: i as u32,
            measured_voltage_nv: 50_000 + ((i % 10) as u32) * 100,
            shapiro_frequency_ghz_scaled: 75_000 + ((i % 20) as u32) * 200,
            residual_flux_noise_permille: 10 + ((i % 5) as u32),
        })
        .collect()
}

#[test]
fn integration_stage215_sqms_quantum_metrology_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD,
        PROFILE_QUANTUM_HALL_RESISTANCE_STANDARD,
        PROFILE_FLUX_QUANTUM_NOISE_CALIBRATION,
        PROFILE_CRYOGENIC_METROLOGICAL_COMPARATOR_BRIDGE,
    ];

    let mut current_epoch = 100;
    let mut engine = SqmsQuantumMetrologyEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_sqms_node((0x20 + step_idx) as u8);
        let node_b = make_test_sqms_node((0x90 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_sqms_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("SQMS full lifecycle execution must succeed");

        assert_eq!(wire.len(), SQMS_QUANTUM_METROLOGY_WIRE_LEN);
        assert_eq!(&wire[0..4], &SQMS_QUANTUM_METROLOGY_MAGIC);
        assert_eq!(wire[4], SQMS_QUANTUM_METROLOGY_VERSION);
        assert_eq!(wire[5], FLAG_ALL_SQMS_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_junction_pair_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_SQMS_LATENCY_NS);

        let decoded = SqmsQuantumMetrologyDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage215_sqms_quantum_metrology_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SqmsQuantumMetrologyEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_sqms_node(0x41);
    let node_b = make_test_sqms_node(0x42);

    let (_desc, wire) = engine
        .execute_full_sqms_lifecycle(
            PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD,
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

        let res = SqmsQuantumMetrologyDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = SqmsQuantumMetrologyDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage215_sqms_quantum_metrology_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SqmsQuantumMetrologyEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_sqms_node(0x55);
    let node_b = make_test_sqms_node(0x66);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_sqms_lifecycle(
            PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        SqmsQuantumMetrologyError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = SqmsQuantumMetrologyEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_sqms_lifecycle(
            PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        SqmsQuantumMetrologyError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
