#![forbid(unsafe_code)]
//! # Stage 203 Integration Tests: Quantum Degenerate Fermi Gas Simulator & Feshbach BCS-BEC Crossover Superfluid Engine

use hyperii_crypto::degenerate_fermi_gas::{
    make_test_hdfg_node, HdfgDegenerateFermiGasDescriptor, HdfgDegenerateFermiGasEngine,
    HdfgDegenerateFermiGasError, HdfgFermiGasTelemetryEntry, HdfgTrapCalibrationEntry,
    FLAG_ALL_HDFG_STAGES, HDFG_FERMI_GAS_MAGIC, HDFG_FERMI_GAS_VERSION, HDFG_FERMI_GAS_WIRE_LEN,
    MAX_HDFG_LATENCY_NS, PROFILE_OPTICAL_LATTICE_FERMI_HUBBARD_SIMULATOR,
    PROFILE_SPIN_ORBIT_COUPLED_TOPOLOGICAL_FERMI_GAS,
    PROFILE_STRONGLY_INTERACTING_POLARIZED_FERMI_GAS, PROFILE_UNITARY_FERMI_GAS_SUPERFLUID,
};

fn generate_test_calibrations(count: usize) -> Vec<HdfgTrapCalibrationEntry> {
    (0..count)
        .map(|i| HdfgTrapCalibrationEntry {
            pulse_index: i as u32,
            optical_trap_depth_microkelvin: 80 + ((i % 30) as u32) * 4,
            feshbach_field_milligauss: 832_000 + ((i % 20) as u32) * 50,
            axial_radial_trap_aspect_ratio_scaled: 9_500 + ((i % 15) as u32) * 100,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HdfgFermiGasTelemetryEntry> {
    (0..count)
        .map(|i| HdfgFermiGasTelemetryEntry {
            pulse_index: i as u32,
            fermi_temperature_fraction_permille: 35 + ((i % 25) as u32) * 3,
            superfluid_pairing_gap_micro_ef: 380 + ((i % 20) as u32) * 10,
            condensate_fraction_permille: 720 + ((i % 15) as u32) * 12,
        })
        .collect()
}

#[test]
fn integration_stage203_hdfg_fermi_gas_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_UNITARY_FERMI_GAS_SUPERFLUID,
        PROFILE_STRONGLY_INTERACTING_POLARIZED_FERMI_GAS,
        PROFILE_OPTICAL_LATTICE_FERMI_HUBBARD_SIMULATOR,
        PROFILE_SPIN_ORBIT_COUPLED_TOPOLOGICAL_FERMI_GAS,
    ];

    let mut current_epoch = 100;
    let mut engine = HdfgDegenerateFermiGasEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hdfg_node((0x10 + step_idx) as u8);
        let node_b = make_test_hdfg_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hdfg_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HDFG full lifecycle execution must succeed");

        assert_eq!(wire.len(), HDFG_FERMI_GAS_WIRE_LEN);
        assert_eq!(&wire[0..4], &HDFG_FERMI_GAS_MAGIC);
        assert_eq!(wire[4], HDFG_FERMI_GAS_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HDFG_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_atom_pulse_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HDFG_LATENCY_NS);

        let decoded = HdfgDegenerateFermiGasDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage203_hdfg_fermi_gas_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HdfgDegenerateFermiGasEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hdfg_node(0x31);
    let node_b = make_test_hdfg_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hdfg_lifecycle(
            PROFILE_UNITARY_FERMI_GAS_SUPERFLUID,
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

        let res = HdfgDegenerateFermiGasDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = HdfgDegenerateFermiGasDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage203_hdfg_fermi_gas_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HdfgDegenerateFermiGasEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_hdfg_node(0x44);
    let node_b = make_test_hdfg_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_hdfg_lifecycle(
            PROFILE_UNITARY_FERMI_GAS_SUPERFLUID,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        HdfgDegenerateFermiGasError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = HdfgDegenerateFermiGasEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_hdfg_lifecycle(
            PROFILE_UNITARY_FERMI_GAS_SUPERFLUID,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        HdfgDegenerateFermiGasError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
