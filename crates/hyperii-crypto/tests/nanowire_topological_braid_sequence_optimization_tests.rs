#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_braid_sequence_optimization::{
    make_test_snbo_node, SnboBraidCalibrationEntry, SnboDescriptor, SnboOptimizationEngine,
    SnboOptimizationError, SnboOptimizationTelemetryEntry, MAX_SNBO_LATENCY_NS,
    PROFILE_FAULT_TOLERANT_BRAID_COMPILER_DIRECTOR, PROFILE_FIBONACCI_ANYON_GATE_SYNTHESIS,
    PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION, PROFILE_TOPOLOGICAL_CIRCUIT_DEPTH_COMPACTION,
    SNBO_OPTIMIZATION_MAGIC, SNBO_OPTIMIZATION_WIRE_LEN,
};

#[test]
fn integration_stage281_snbo_braid_optimization_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION,
        PROFILE_FIBONACCI_ANYON_GATE_SYNTHESIS,
        PROFILE_TOPOLOGICAL_CIRCUIT_DEPTH_COMPACTION,
        PROFILE_FAULT_TOLERANT_BRAID_COMPILER_DIRECTOR,
    ];

    let calibration: Vec<SnboBraidCalibrationEntry> = (1..=16).map(make_test_snbo_node).collect();
    let telemetry: Vec<SnboOptimizationTelemetryEntry> = (1..=16)
        .map(|i| SnboOptimizationTelemetryEntry {
            node_id: i,
            synthesis_fidelity_permille: 950 + (i % 5) * 10,
            depth_reduction_ratio_permille: 300 + (i % 20) * 10,
            optimized_generator_count: 8 + (i % 8) * 2,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnboOptimizationEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snbo_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 281 lifecycle execution failed");

        assert_eq!(wire.len(), SNBO_OPTIMIZATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNBO_OPTIMIZATION_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_braid_nodes_count, 16);
        assert!(desc.mean_synthesis_fidelity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_SNBO_LATENCY_NS);

        let decoded =
            SnboDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage281_snbo_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let calibration: Vec<SnboBraidCalibrationEntry> = (1..=16).map(make_test_snbo_node).collect();
    let telemetry: Vec<SnboOptimizationTelemetryEntry> = (1..=16)
        .map(|i| SnboOptimizationTelemetryEntry {
            node_id: i,
            synthesis_fidelity_permille: 950 + (i % 5) * 10,
            depth_reduction_ratio_permille: 300 + (i % 20) * 10,
            optimized_generator_count: 8 + (i % 8) * 2,
        })
        .collect();

    let mut engine = SnboOptimizationEngine::new(0).with_auth_key(auth_key);
    let (_desc, wire) = engine
        .execute_full_snbo_lifecycle(
            PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Baseline execution failed");

    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Node count
        16,  // Mean fidelity
        20,  // Mean depth reduction
        24,  // Mean sequence length
        40,  // Latency ns
        48,  // Master HGEI
        80,  // Target HGEI
        112, // Merkle root
        144, // Telemetry digest
        208, // MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        assert!(
            SnboDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage281_snbo_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnboOptimizationEngine::new(50).with_auth_key(auth_key);
    let calibration: Vec<SnboBraidCalibrationEntry> = (1..=8).map(make_test_snbo_node).collect();
    let telemetry: Vec<SnboOptimizationTelemetryEntry> = (1..=8)
        .map(|i| SnboOptimizationTelemetryEntry {
            node_id: i,
            synthesis_fidelity_permille: 950,
            depth_reduction_ratio_permille: 350,
            optimized_generator_count: 10,
        })
        .collect();

    let res_reg = engine.execute_full_snbo_lifecycle(
        PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        50,
    );
    assert_eq!(
        res_reg.unwrap_err(),
        SnboOptimizationError::NonMonotonicEpoch {
            current: 50,
            attempted: 50
        }
    );

    let res_ok = engine.execute_full_snbo_lifecycle(
        PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        51,
    );
    assert!(res_ok.is_ok());
}
