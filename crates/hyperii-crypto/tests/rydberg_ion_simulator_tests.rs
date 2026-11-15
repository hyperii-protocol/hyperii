#![forbid(unsafe_code)]
//! # Stage 199 Integration Tests: Trapped Rydberg Ion Quantum Simulator & Phonon-Coupled Coulomb Crystal Multipole Engine

use hyperii_crypto::rydberg_ion_simulator::{
    make_test_hric_node, HricMultipoleTelemetryEntry, HricRydbergIonDescriptor,
    HricRydbergIonEngine, HricRydbergIonError, HricTrapCalibrationEntry, FLAG_ALL_HRIC_STAGES,
    HRIC_RYDBERG_ION_MAGIC, HRIC_RYDBERG_ION_VERSION, HRIC_RYDBERG_ION_WIRE_LEN,
    MAX_HRIC_LATENCY_NS, PROFILE_BARIUM_138_ELECTRIC_OCTUPOLE_TRANSITION_CLOCK,
    PROFILE_CALCIUM_40_PHONON_COUPLED_MULTIPOLE_SIMULATOR,
    PROFILE_PLANAR_CRYOGENIC_SURFACE_TRAP_RYDBERG_LATTICE,
    PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
};

fn generate_test_calibrations(count: usize) -> Vec<HricTrapCalibrationEntry> {
    (0..count)
        .map(|i| HricTrapCalibrationEntry {
            ion_index: i as u32,
            principal_quantum_number_n: 45 + ((i % 25) as u32),
            secular_trap_frequency_khz: 1_200 + ((i % 20) as u32) * 50,
            electric_polarizability_scaled: 60_000 + ((i % 15) as u32) * 10_000,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HricMultipoleTelemetryEntry> {
    (0..count)
        .map(|i| HricMultipoleTelemetryEntry {
            ion_index: i as u32,
            rydberg_lifetime_us: 120 + ((i % 20) as u32) * 15,
            phonon_exchange_rate_khz: 60 + ((i % 15) as u32) * 10,
            entanglement_fidelity_permille: 940 + ((i % 10) as u32) * 5,
        })
        .collect()
}

#[test]
fn integration_stage199_hric_rydberg_ion_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
        PROFILE_CALCIUM_40_PHONON_COUPLED_MULTIPOLE_SIMULATOR,
        PROFILE_BARIUM_138_ELECTRIC_OCTUPOLE_TRANSITION_CLOCK,
        PROFILE_PLANAR_CRYOGENIC_SURFACE_TRAP_RYDBERG_LATTICE,
    ];

    let mut current_epoch = 100;
    let mut engine = HricRydbergIonEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hric_node((0x10 + step_idx) as u8);
        let node_b = make_test_hric_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hric_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HRIC full lifecycle execution must succeed");

        assert_eq!(wire.len(), HRIC_RYDBERG_ION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HRIC_RYDBERG_ION_MAGIC);
        assert_eq!(wire[4], HRIC_RYDBERG_ION_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HRIC_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_ion_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HRIC_LATENCY_NS);

        let decoded = HricRydbergIonDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage199_hric_rydberg_ion_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HricRydbergIonEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hric_node(0x31);
    let node_b = make_test_hric_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hric_lifecycle(
            PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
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

        let res = HricRydbergIonDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let key_tamper_res = HricRydbergIonDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(matches!(
        key_tamper_res,
        Err(HricRydbergIonError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage199_hric_rydberg_ion_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HricRydbergIonEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(12);
    let telemetry = generate_test_telemetry(12);
    let node_a = make_test_hric_node(0x41);
    let node_b = make_test_hric_node(0x42);

    // Non-monotonic epoch rejection
    assert!(matches!(
        engine.execute_full_hric_lifecycle(
            PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
            &calibrations,
            &telemetry,
            50,
            &node_a,
            &node_b,
        ),
        Err(HricRydbergIonError::NonMonotonicEpoch { .. })
    ));

    // Endpoint identity collision
    assert!(matches!(
        engine.execute_full_hric_lifecycle(
            PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        ),
        Err(HricRydbergIonError::EndpointIdentityCollision)
    ));

    // Invalid profile ID
    assert!(matches!(
        engine.execute_full_hric_lifecycle(0, &calibrations, &telemetry, 52, &node_a, &node_b,),
        Err(HricRydbergIonError::InvalidProfileId { .. })
    ));

    // Empty calibrations
    assert!(matches!(
        engine.execute_full_hric_lifecycle(
            PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
            &[],
            &telemetry,
            53,
            &node_a,
            &node_b,
        ),
        Err(HricRydbergIonError::EmptyCalibrationEntries)
    ));

    // Empty telemetry
    assert!(matches!(
        engine.execute_full_hric_lifecycle(
            PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
            &calibrations,
            &[],
            54,
            &node_a,
            &node_b,
        ),
        Err(HricRydbergIonError::EmptyTelemetryEntries)
    ));
}
