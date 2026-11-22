#![forbid(unsafe_code)]
//! Integration tests for Stage 261: Cryogenic Superconducting Nanowire Topological Anyonic Magic State Distillation & Fault-Tolerant Non-Clifford Synthesis Engine (`SNAT`, ADR-492, `CONF-243`)

use hyperii_crypto::nanowire_topological_anyonic_magic_state_distillation::{
    make_test_snat_node, SnatDescriptor, SnatDistillationTelemetryEntry,
    SnatFactoryCalibrationEntry, SnatMagicDistillationEngine, MAX_SNAT_LATENCY_NS,
    PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION, PROFILE_BRAVIY_KITAEV_TRIORTHOGONAL_SYNTHESIS,
    PROFILE_CRYOGENIC_T_GATE_FACTORY_EXPANSION, PROFILE_TOPOLOGICAL_NON_CLIFFORD_INJECTION,
    SNAT_MAGIC_DISTILLATION_MAGIC, SNAT_MAGIC_DISTILLATION_WIRE_LEN,
};

#[test]
fn test_integration_stage261_snat_full_lifecycle_across_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let profiles = [
        (
            PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
            "15-to-1 Magic State Distillation",
        ),
        (
            PROFILE_BRAVIY_KITAEV_TRIORTHOGONAL_SYNTHESIS,
            "Bravyi-Kitaev Triorthogonal Synthesis",
        ),
        (
            PROFILE_CRYOGENIC_T_GATE_FACTORY_EXPANSION,
            "Cryogenic T-Gate Factory Expansion",
        ),
        (
            PROFILE_TOPOLOGICAL_NON_CLIFFORD_INJECTION,
            "Topological Non-Clifford Injection",
        ),
    ];

    let entries: Vec<SnatFactoryCalibrationEntry> = (1..=16).map(make_test_snat_node).collect();

    let telemetry: Vec<SnatDistillationTelemetryEntry> = (1..=16)
        .map(|i| SnatDistillationTelemetryEntry {
            node_id: i,
            distilled_state_fidelity_permille: 992 + (i % 8),
            t_gate_synthesis_accuracy_permille: 990 + (i % 9),
            error_suppression_factor: 1500 + (i % 50) * 10,
        })
        .collect();

    for (epoch_idx, &(profile_id, label)) in profiles.iter().enumerate() {
        let mut engine = SnatMagicDistillationEngine::new(epoch_idx as u32).with_auth_key(auth_key);

        let (descriptor, wire_bytes) = engine
            .execute_full_snat_lifecycle(
                profile_id,
                &entries,
                &telemetry,
                &tx_master,
                &rx_target,
                (epoch_idx as u32) + 1,
            )
            .unwrap_or_else(|_| panic!("Failed to execute SNAT lifecycle for {label}"));

        assert_eq!(wire_bytes.len(), SNAT_MAGIC_DISTILLATION_WIRE_LEN);
        assert_eq!(descriptor.magic, SNAT_MAGIC_DISTILLATION_MAGIC);
        assert_eq!(descriptor.profile_id, profile_id);
        assert_eq!(descriptor.epoch, (epoch_idx as u32) + 1);
        assert_eq!(descriptor.evaluated_distillation_factories_count, 16);
        assert!(descriptor.mean_distilled_state_fidelity_permille >= 950);
        assert!(descriptor.mean_t_gate_synthesis_accuracy_permille >= 950);
        assert!(descriptor.mean_distillation_cycle_time_ns >= 300);
        assert!(descriptor.mean_error_suppression_factor >= 1500);
        assert!(descriptor.execution_latency_ns <= MAX_SNAT_LATENCY_NS);

        let parsed = SnatDescriptor::from_wire_bytes(&wire_bytes, &auth_key)
            .unwrap_or_else(|_| panic!("Failed to parse wire bytes for {label}"));
        assert_eq!(parsed, descriptor);
    }
}

#[test]
fn test_integration_stage261_snat_16_point_tamper_matrix() {
    let auth_key = [0x3Cu8; 32];
    let tx_master = [0x01u8; 32];
    let rx_target = [0x02u8; 32];

    let mut engine = SnatMagicDistillationEngine::new(0).with_auth_key(auth_key);
    let entries = vec![
        make_test_snat_node(101),
        make_test_snat_node(102),
        make_test_snat_node(103),
    ];
    let telemetry = vec![
        SnatDistillationTelemetryEntry {
            node_id: 101,
            distilled_state_fidelity_permille: 994,
            t_gate_synthesis_accuracy_permille: 991,
            error_suppression_factor: 1540,
        },
        SnatDistillationTelemetryEntry {
            node_id: 102,
            distilled_state_fidelity_permille: 995,
            t_gate_synthesis_accuracy_permille: 992,
            error_suppression_factor: 1550,
        },
        SnatDistillationTelemetryEntry {
            node_id: 103,
            distilled_state_fidelity_permille: 996,
            t_gate_synthesis_accuracy_permille: 993,
            error_suppression_factor: 1560,
        },
    ];

    let (_desc, wire_bytes) = engine
        .execute_full_snat_lifecycle(
            PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
            &entries,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Execution failed");

    // 16 critical tamper points
    let tamper_offsets = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        2,   // Magic byte 2
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile low byte
        8,   // Epoch low byte
        12,  // Evaluated distillation factories count
        16,  // Mean distilled state fidelity
        20,  // Mean T-gate synthesis accuracy
        40,  // Latency
        48,  // Master HGEI start
        80,  // Target HGEI start
        112, // Merkle root start
        208, // Keyed BLAKE3 MAC start
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire_bytes;
        tampered[offset] ^= 0xAA;
        assert!(
            SnatDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tampered byte at offset {offset} must fail verification"
        );
    }
}

#[test]
fn test_integration_stage261_snat_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnatMagicDistillationEngine::new(10).with_auth_key(auth_key);

    let entries = vec![make_test_snat_node(1)];
    let telemetry = vec![SnatDistillationTelemetryEntry {
        node_id: 1,
        distilled_state_fidelity_permille: 995,
        t_gate_synthesis_accuracy_permille: 991,
        error_suppression_factor: 1530,
    }];

    // Epoch regression check (requested 10 <= current 10)
    let res = engine.execute_full_snat_lifecycle(
        PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(res.is_err());

    // Valid forward epoch transition
    let res = engine.execute_full_snat_lifecycle(
        PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res.is_ok());

    // Second regression check (requested 11 <= current 11)
    let res2 = engine.execute_full_snat_lifecycle(
        PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res2.is_err());
}
