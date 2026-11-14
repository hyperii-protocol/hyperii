#![forbid(unsafe_code)]
//! # Stage 185 Integration Tests: Quantum Gas Microscope (QGM) & Single-Atom Resolved Many-Body Simulation Engine

use hyperii_crypto::quantum_gas_microscope::{
    make_test_qgm_node, QgmManyBodyTelemetryEntry, QgmSiteCalibrationEntry,
    QuantumGasMicroscopeDescriptor, QuantumGasMicroscopeEngine, QuantumGasMicroscopeError,
    FLAG_ALL_QGM_STAGES, MAX_QGM_LATENCY_NS,
    PROFILE_LITHIUM_6_FERMI_HUBBARD_ANTIFERROMAGNETIC_LATTICE,
    PROFILE_POTASSIUM_40_FERMIONIC_SPIN_CHARGE_SEPARATION,
    PROFILE_RUBIDIUM_87_BOSE_HUBBARD_MOTT_INSULATOR_SUPERFLUID,
    PROFILE_STRONTIUM_84_SU_N_STRONGLY_CORRELATED_LATTICE, QUANTUM_GAS_MICROSCOPE_MAGIC,
    QUANTUM_GAS_MICROSCOPE_VERSION, QUANTUM_GAS_MICROSCOPE_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<QgmSiteCalibrationEntry> {
    (0..count)
        .map(|i| QgmSiteCalibrationEntry {
            site_index: i as u32,
            lattice_depth_recoil_er: 25 + ((i % 20) as u32),
            molasses_temp_nk: 300 + ((i % 15) as u32) * 25,
            single_site_fidelity_permille: 960 + ((i % 8) as u32) * 5,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<QgmManyBodyTelemetryEntry> {
    (0..count)
        .map(|i| QgmManyBodyTelemetryEntry {
            site_index: i as u32,
            spin_polarization_permille: 920 + ((i % 15) as u32) * 4,
            antiferromagnetic_correlation_permille: 820 + ((i % 12) as u32) * 10,
            parity_projection_permille: 940 + ((i % 10) as u32) * 5,
        })
        .collect()
}

#[test]
fn integration_stage185_quantum_gas_microscope_lifecycle() {
    let profiles = [
        PROFILE_LITHIUM_6_FERMI_HUBBARD_ANTIFERROMAGNETIC_LATTICE,
        PROFILE_RUBIDIUM_87_BOSE_HUBBARD_MOTT_INSULATOR_SUPERFLUID,
        PROFILE_POTASSIUM_40_FERMIONIC_SPIN_CHARGE_SEPARATION,
        PROFILE_STRONTIUM_84_SU_N_STRONGLY_CORRELATED_LATTICE,
    ];

    let mut current_epoch = 100;
    let mut engine = QuantumGasMicroscopeEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_qgm_node((0x10 + step_idx) as u8);
        let node_b = make_test_qgm_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_qgm_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), QUANTUM_GAS_MICROSCOPE_WIRE_LEN);
        assert_eq!(desc.magic, QUANTUM_GAS_MICROSCOPE_MAGIC);
        assert_eq!(desc.version, QUANTUM_GAS_MICROSCOPE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_QGM_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.resolved_site_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_QGM_LATENCY_NS);

        let decoded = QuantumGasMicroscopeDescriptor::from_wire_bytes(&wire)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage185_quantum_gas_microscope_16_point_tamper_matrix() {
    let node_a = make_test_qgm_node(0x33);
    let node_b = make_test_qgm_node(0x77);

    let mut engine = QuantumGasMicroscopeEngine::new(50);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_qgm_lifecycle(
            PROFILE_LITHIUM_6_FERMI_HUBBARD_ANTIFERROMAGNETIC_LATTICE,
            &calibrations,
            &telemetry,
            60,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution failed");

    // 16 tamper points across distinct semantic regions
    let tamper_offsets = [
        0, 1, 3,   // Magic
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Resolved site count
        16,  // Lattice depth
        20,  // Molasses temp
        24,  // Single site fidelity
        28,  // Spin polarization
        40,  // Latency
        48,  // Node A
        80,  // Node B
        208, // Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let res = QuantumGasMicroscopeDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte {offset} should have failed verification"
        );
    }
}

#[test]
fn integration_stage185_quantum_gas_microscope_edge_cases_and_conformance() {
    let node_a = make_test_qgm_node(0x44);
    let node_b = make_test_qgm_node(0x88);

    let mut engine = QuantumGasMicroscopeEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Non-monotonic epoch check
    let res = engine.execute_full_qgm_lifecycle(
        PROFILE_LITHIUM_6_FERMI_HUBBARD_ANTIFERROMAGNETIC_LATTICE,
        &calibrations,
        &telemetry,
        10, // Not > 10
        &node_a,
        &node_b,
    );
    assert!(matches!(
        res,
        Err(QuantumGasMicroscopeError::NonMonotonicEpoch { .. })
    ));

    // Collision check
    let res_coll = engine.execute_full_qgm_lifecycle(
        PROFILE_LITHIUM_6_FERMI_HUBBARD_ANTIFERROMAGNETIC_LATTICE,
        &calibrations,
        &telemetry,
        20,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res_coll.unwrap_err(),
        QuantumGasMicroscopeError::EndpointIdentityCollision
    );
}
