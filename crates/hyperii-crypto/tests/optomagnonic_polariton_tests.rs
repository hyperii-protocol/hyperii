#![forbid(unsafe_code)]
//! # Stage 197 Integration Tests: Cavity Optomagnonic Polariton Quantum Transduction & Hybrid Microwave-to-Optical Conversion Engine

use hyperii_crypto::optomagnonic_polariton::{
    make_test_hcom_node, HcomOptomagnonicDescriptor, HcomOptomagnonicEngine, HcomOptomagnonicError,
    HcomPolaritonTelemetryEntry, HcomTransductionCalibrationEntry, FLAG_ALL_HCOM_STAGES,
    HCOM_OPTOMAGNONIC_MAGIC, HCOM_OPTOMAGNONIC_VERSION, HCOM_OPTOMAGNONIC_WIRE_LEN,
    MAX_HCOM_LATENCY_NS, PROFILE_COAXIAL_SUPERCONDUCTING_RESONATOR_OPTOMAGNONIC_BRIDGE,
    PROFILE_LITHIUM_NIOBATE_MAGNON_POLARITON_HYBRID_CONVERTER,
    PROFILE_QUANTUM_INTERNET_MICROWAVE_TO_TELECOM_NODE,
    PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
};

fn generate_test_calibrations(count: usize) -> Vec<HcomTransductionCalibrationEntry> {
    (0..count)
        .map(|i| HcomTransductionCalibrationEntry {
            transducer_index: i as u32,
            ferromagnetic_resonance_mhz: 6_000 + ((i % 25) as u32) * 200,
            optomagnonic_coupling_rate_khz: 100 + ((i % 20) as u32) * 50,
            microwave_to_optical_efficiency_permille: 400 + ((i % 15) as u32) * 30,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HcomPolaritonTelemetryEntry> {
    (0..count)
        .map(|i| HcomPolaritonTelemetryEntry {
            transducer_index: i as u32,
            added_thermal_noise_quanta_scaled: 40 + ((i % 15) as u32) * 10,
            cavity_photon_lifetime_ns: 150 + ((i % 20) as u32) * 25,
            polariton_coherence_time_us: 80 + ((i % 25) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage197_hcom_optomagnonic_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
        PROFILE_LITHIUM_NIOBATE_MAGNON_POLARITON_HYBRID_CONVERTER,
        PROFILE_COAXIAL_SUPERCONDUCTING_RESONATOR_OPTOMAGNONIC_BRIDGE,
        PROFILE_QUANTUM_INTERNET_MICROWAVE_TO_TELECOM_NODE,
    ];

    let mut current_epoch = 100;
    let mut engine = HcomOptomagnonicEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hcom_node((0x10 + step_idx) as u8);
        let node_b = make_test_hcom_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hcom_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HCOM full lifecycle execution must succeed");

        assert_eq!(wire.len(), HCOM_OPTOMAGNONIC_WIRE_LEN);
        assert_eq!(&wire[0..4], &HCOM_OPTOMAGNONIC_MAGIC);
        assert_eq!(wire[4], HCOM_OPTOMAGNONIC_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HCOM_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_transducer_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HCOM_LATENCY_NS);

        let decoded = HcomOptomagnonicDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage197_hcom_optomagnonic_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HcomOptomagnonicEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hcom_node(0x31);
    let node_b = make_test_hcom_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hcom_lifecycle(
            PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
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

        let res = HcomOptomagnonicDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let key_tamper_res = HcomOptomagnonicDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(matches!(
        key_tamper_res,
        Err(HcomOptomagnonicError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage197_hcom_optomagnonic_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HcomOptomagnonicEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(12);
    let telemetry = generate_test_telemetry(12);
    let node_a = make_test_hcom_node(0x41);
    let node_b = make_test_hcom_node(0x42);

    // Non-monotonic epoch rejection
    assert!(matches!(
        engine.execute_full_hcom_lifecycle(
            PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
            &calibrations,
            &telemetry,
            50,
            &node_a,
            &node_b,
        ),
        Err(HcomOptomagnonicError::NonMonotonicEpoch { .. })
    ));

    // Endpoint identity collision
    assert!(matches!(
        engine.execute_full_hcom_lifecycle(
            PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        ),
        Err(HcomOptomagnonicError::EndpointIdentityCollision)
    ));

    // Invalid profile ID
    assert!(matches!(
        engine.execute_full_hcom_lifecycle(0, &calibrations, &telemetry, 52, &node_a, &node_b,),
        Err(HcomOptomagnonicError::InvalidProfileId { .. })
    ));

    // Empty calibrations
    assert!(matches!(
        engine.execute_full_hcom_lifecycle(
            PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
            &[],
            &telemetry,
            53,
            &node_a,
            &node_b,
        ),
        Err(HcomOptomagnonicError::EmptyCalibrationEntries)
    ));

    // Empty telemetry
    assert!(matches!(
        engine.execute_full_hcom_lifecycle(
            PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
            &calibrations,
            &[],
            54,
            &node_a,
            &node_b,
        ),
        Err(HcomOptomagnonicError::EmptyTelemetryEntries)
    ));
}
