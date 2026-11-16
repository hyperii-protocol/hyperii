#![forbid(unsafe_code)]
//! # Stage 221 Integration Tests: Quantum-Acoustic Surface Acoustic Wave (SAW) Phonon Resonator & Piezoelectric Superconducting Transduction Engine

use hyperii_crypto::quantum_acoustic_saw_transduction::{
    make_test_qasw_node, QaswDescriptor, QaswPhononModeTelemetryEntry,
    QaswPhononTransductionEngine, QaswPhononTransductionError, QaswTransducerFingerEntry,
    FLAG_ALL_QASW_STAGES, MAX_QASW_LATENCY_NS, PROFILE_CRYOGENIC_PHONON_CAVITY_QED,
    PROFILE_DIAMOND_NV_ACOUSTIC_SPIN_COUPLING, PROFILE_GALLIUM_ARSENIDE_GHZ_WAVEGUIDE,
    PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION, QASW_PHONON_TRANSDUCTION_MAGIC,
    QASW_PHONON_TRANSDUCTION_VERSION, QASW_PHONON_TRANSDUCTION_WIRE_LEN,
};

fn generate_test_fingers(count: usize) -> Vec<QaswTransducerFingerEntry> {
    (0..count)
        .map(|i| QaswTransducerFingerEntry {
            finger_id: i as u32,
            electrode_pitch_nm: 500 + ((i % 20) as u32) * 20,
            aperture_length_um: 80 + ((i % 15) as u32) * 5,
            acoustic_velocity_mps: 3_900 + ((i % 10) as u32) * 20,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<QaswPhononModeTelemetryEntry> {
    (0..count)
        .map(|i| QaswPhononModeTelemetryEntry {
            mode_id: i as u32,
            coupling_efficiency_permille: 980 + ((i % 10) as u32),
            transduction_loss_millidb: 250 + ((i % 20) as u32) * 10,
            polariton_coherence_us: 1_200 + ((i % 15) as u32) * 50,
        })
        .collect()
}

#[test]
fn integration_stage221_qasw_phonon_transduction_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION,
        PROFILE_GALLIUM_ARSENIDE_GHZ_WAVEGUIDE,
        PROFILE_DIAMOND_NV_ACOUSTIC_SPIN_COUPLING,
        PROFILE_CRYOGENIC_PHONON_CAVITY_QED,
    ];

    let mut current_epoch = 100;
    let mut engine = QaswPhononTransductionEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_qasw_node((0x20 + step_idx) as u8);
        let node_b = make_test_qasw_node((0x90 + step_idx) as u8);
        current_epoch += 10;

        let fingers = generate_test_fingers(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_qasw_lifecycle(
                profile,
                &fingers,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("QASW full lifecycle execution must succeed");

        assert_eq!(wire.len(), QASW_PHONON_TRANSDUCTION_WIRE_LEN);
        assert_eq!(&wire[0..4], &QASW_PHONON_TRANSDUCTION_MAGIC);
        assert_eq!(wire[4], QASW_PHONON_TRANSDUCTION_VERSION);
        assert_eq!(wire[5], FLAG_ALL_QASW_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_phonon_modes_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_QASW_LATENCY_NS);

        let decoded = QaswDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage221_qasw_phonon_transduction_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = QaswPhononTransductionEngine::new(10).with_auth_key(auth_key);
    let fingers = generate_test_fingers(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_qasw_node(0x41);
    let node_b = make_test_qasw_node(0x42);

    let (_desc, wire) = engine
        .execute_full_qasw_lifecycle(
            PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION,
            &fingers,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Baseline execution must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile ID byte 0
        8,   // Epoch byte 0
        12,  // Evaluated phonon modes count
        16,  // Mean acoustic resonance frequency
        20,  // Mean electromechanical coupling efficiency
        24,  // Mean piezoelectric transduction loss
        28,  // Mean phonon polariton coherence time
        32,  // Mean quantum transduction fidelity
        48,  // Tx Master HGEI start
        80,  // Rx Target HGEI start
        112, // Geometry root start
        144, // Telemetry digest start
    ];

    for &offset in &tamper_offsets {
        let mut tampered_wire = wire;
        tampered_wire[offset] ^= 0x5A;
        let res = QaswDescriptor::from_wire_bytes(&tampered_wire, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {offset} must be strictly rejected"
        );
    }
}

#[test]
fn integration_stage221_qasw_phonon_transduction_edge_cases() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_qasw_node(0x11);
    let node_b = make_test_qasw_node(0x22);

    let mut engine = QaswPhononTransductionEngine::new(50).with_auth_key(auth_key);
    let fingers = generate_test_fingers(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision
    let collision_res = engine.execute_full_qasw_lifecycle(
        PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION,
        &fingers,
        &telemetry,
        51,
        &node_a,
        &node_a,
    );
    assert_eq!(
        collision_res.err(),
        Some(QaswPhononTransductionError::EndpointIdentityCollision)
    );

    // Non-monotonic epoch
    let non_mono_res = engine.execute_full_qasw_lifecycle(
        PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION,
        &fingers,
        &telemetry,
        49,
        &node_a,
        &node_b,
    );
    assert_eq!(
        non_mono_res.err(),
        Some(QaswPhononTransductionError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 49,
        })
    );
}
