#![forbid(unsafe_code)]

//! Stage 299: SNMU Integration & Conformance Tests (CONF-281)

use hyperii_crypto::nanowire_topological_braiding_universal_circuit_synthesis::*;

fn make_test_snmu_node(id: u32) -> SnmuCircuitCalibrationEntry {
    SnmuCircuitCalibrationEntry {
        node_id: id,
        braid_generator_count: 24,
        cryogenic_temp_uk: 15_000,
        circuit_depth_gates: 1_200,
    }
}

#[test]
fn integration_stage299_snmu_circuit_synthesis_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmuUniversalSynthesisEngine::new(0).with_auth_key(auth_key);

    let mut calibration = Vec::with_capacity(16);
    let mut telemetry = Vec::with_capacity(16);

    for i in 1..=16 {
        calibration.push(SnmuCircuitCalibrationEntry {
            node_id: i,
            braid_generator_count: 10 + (i % 20),
            cryogenic_temp_uk: 10_000 + i * 500,
            circuit_depth_gates: 500 + i * 100,
        });
        telemetry.push(SnmuSynthesisTelemetryEntry {
            node_id: i,
            synthesis_fidelity_permille: 980 + (i % 20),
            leakage_suppression_db: 50 + (i % 30),
            unitary_distance_ppm: 50 + (i % 20) * 5,
        });
    }

    let (desc, wire) = engine
        .execute_full_snmu_lifecycle(
            PROFILE_UNIVERSAL_BRAID_COMPILATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Stage 299 SNMU full lifecycle execution must succeed");

    assert_eq!(wire.len(), SNMU_CIRCUIT_SYNTHESIS_WIRE_LEN);
    assert_eq!(desc.magic, SNMU_CIRCUIT_SYNTHESIS_MAGIC);
    assert_eq!(desc.version, SNMU_WIRE_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_SNMU_STAGES);
    assert_eq!(desc.profile_id, PROFILE_UNIVERSAL_BRAID_COMPILATION);
    assert_eq!(desc.epoch, 1);
    assert_eq!(desc.evaluated_nodes_count, 16);
    assert!(desc.mean_synthesis_fidelity_permille >= 950);
    assert!(desc.mean_leakage_suppression_db >= 20);
    assert!(desc.execution_latency_ns <= MAX_SNMU_LATENCY_NS);

    let decoded = SnmuDescriptor::from_wire_bytes(&wire, &auth_key)
        .expect("Decoded descriptor must match wire bytes");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage299_snmu_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmuUniversalSynthesisEngine::new(10).with_auth_key(auth_key);

    let calibration = vec![make_test_snmu_node(1)];
    let telemetry = vec![SnmuSynthesisTelemetryEntry {
        node_id: 1,
        synthesis_fidelity_permille: 990,
        leakage_suppression_db: 80,
        unitary_distance_ppm: 100,
    }];

    // Attempt epoch regression: epoch 5 <= 10
    let err = engine
        .execute_full_snmu_lifecycle(
            PROFILE_FAULT_TOLERANT_UNITARY_SYNTHESIS,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            5,
        )
        .expect_err("Epoch regression must be rejected");

    assert!(matches!(
        err,
        SnmuCircuitSynthesisError::NonMonotonicEpoch {
            current: 10,
            next: 5
        }
    ));
}

#[test]
fn integration_stage299_snmu_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmuUniversalSynthesisEngine::new(0).with_auth_key(auth_key);

    let calibration = vec![make_test_snmu_node(1), make_test_snmu_node(2)];
    let telemetry = vec![
        SnmuSynthesisTelemetryEntry {
            node_id: 1,
            synthesis_fidelity_permille: 992,
            leakage_suppression_db: 75,
            unitary_distance_ppm: 150,
        },
        SnmuSynthesisTelemetryEntry {
            node_id: 2,
            synthesis_fidelity_permille: 996,
            leakage_suppression_db: 85,
            unitary_distance_ppm: 90,
        },
    ];

    let (_desc, wire) = engine
        .execute_full_snmu_lifecycle(
            PROFILE_SOLOVAY_KITAEV_TOPOLOGICAL_EXPANSION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle ok");

    // 16-point adversarial bit-tamper matrix across distinct byte offsets
    let tamper_offsets = [
        0, 3, 4, 5, 6, 8, 12, 40, 48, 80, 112, 144, 176, 196, 207, 239,
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x80;
        let res = SnmuDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Adversarial bit inversion at offset {offset} must fail MAC verification"
        );
    }
}
