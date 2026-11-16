#![forbid(unsafe_code)]
//! # Stage 213 Integration Tests: Superconducting Fluxonium Qubit Millimeter-Wave Dispersive Readout Engine

use hyperii_crypto::fluxonium_dispersive_readout::{
    make_test_sfmd_node, SfmdCavityCalibrationEntry, SfmdFluxoniumReadoutDescriptor,
    SfmdFluxoniumReadoutEngine, SfmdFluxoniumReadoutError, SfmdReadoutTelemetryEntry,
    FLAG_ALL_SFMD_STAGES, MAX_SFMD_LATENCY_NS, PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT,
    PROFILE_MILLIMETER_WAVE_HETERODYNE_READOUT, PROFILE_QUANTUM_NON_DEMOLITION_MEASUREMENT,
    PROFILE_QUASIPARTICLE_PARITY_TUNNELING_DETECTION, SFMD_FLUXONIUM_READOUT_MAGIC,
    SFMD_FLUXONIUM_READOUT_VERSION, SFMD_FLUXONIUM_READOUT_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<SfmdCavityCalibrationEntry> {
    (0..count)
        .map(|i| SfmdCavityCalibrationEntry {
            qubit_id: i as u32,
            cavity_bare_freq_ghz_scaled: 10_000 + ((i % 20) as u32) * 100,
            coupling_strength_g_mhz: 200 + ((i % 15) as u32) * 5,
            cavity_linewidth_kappa_khz: 500 + ((i % 10) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SfmdReadoutTelemetryEntry> {
    (0..count)
        .map(|i| SfmdReadoutTelemetryEntry {
            qubit_id: i as u32,
            measured_shift_mhz: 15 + ((i % 10) as u32),
            snr_mdb: 18_000 + ((i % 20) as u32) * 50,
            fidelity_permille: 990 + ((i % 10) as u32),
        })
        .collect()
}

#[test]
fn integration_stage213_sfmd_fluxonium_readout_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT,
        PROFILE_MILLIMETER_WAVE_HETERODYNE_READOUT,
        PROFILE_QUASIPARTICLE_PARITY_TUNNELING_DETECTION,
        PROFILE_QUANTUM_NON_DEMOLITION_MEASUREMENT,
    ];

    let mut current_epoch = 100;
    let mut engine = SfmdFluxoniumReadoutEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_sfmd_node((0x10 + step_idx) as u8);
        let node_b = make_test_sfmd_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_sfmd_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("SFMD full lifecycle execution must succeed");

        assert_eq!(wire.len(), SFMD_FLUXONIUM_READOUT_WIRE_LEN);
        assert_eq!(&wire[0..4], &SFMD_FLUXONIUM_READOUT_MAGIC);
        assert_eq!(wire[4], SFMD_FLUXONIUM_READOUT_VERSION);
        assert_eq!(wire[5], FLAG_ALL_SFMD_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_fluxonium_qubit_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_SFMD_LATENCY_NS);

        let decoded = SfmdFluxoniumReadoutDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage213_sfmd_fluxonium_readout_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SfmdFluxoniumReadoutEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_sfmd_node(0x31);
    let node_b = make_test_sfmd_node(0x32);

    let (_desc, wire) = engine
        .execute_full_sfmd_lifecycle(
            PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT,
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

        let res = SfmdFluxoniumReadoutDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = SfmdFluxoniumReadoutDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage213_sfmd_fluxonium_readout_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SfmdFluxoniumReadoutEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_sfmd_node(0x44);
    let node_b = make_test_sfmd_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_sfmd_lifecycle(
            PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        SfmdFluxoniumReadoutError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = SfmdFluxoniumReadoutEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_sfmd_lifecycle(
            PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        SfmdFluxoniumReadoutError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
