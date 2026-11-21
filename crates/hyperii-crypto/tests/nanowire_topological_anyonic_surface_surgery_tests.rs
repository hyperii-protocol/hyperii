#![forbid(unsafe_code)]
//! Integration tests for Stage 257: Cryogenic Superconducting Nanowire Topological Anyonic Surface Code Lattice Surgery & Transversal Fault-Tolerant Gate Synthesis Engine (`SNAS`, ADR-488, `CONF-239`)

use hyperii_crypto::nanowire_topological_anyonic_surface_surgery::{
    make_test_snas_node, SnasDescriptor, SnasPatchCalibrationEntry, SnasPatchTelemetryEntry,
    SnasSurfaceSurgeryEngine, MAX_SNAS_LATENCY_NS,
    PROFILE_CRYOGENIC_NON_ABELIAN_BRAID_TRANSDUCTION, PROFILE_SURFACE_CODE_PATCH_MERGING,
    PROFILE_TOPOLOGICAL_MAGIC_STATE_INJECTION, PROFILE_TWIST_DEFECT_TRANSVERSAL_CNOT,
    SNAS_SURFACE_SURGERY_MAGIC, SNAS_SURFACE_SURGERY_WIRE_LEN,
};

#[test]
fn test_integration_stage257_snas_full_lifecycle_across_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let profiles = [
        (
            PROFILE_SURFACE_CODE_PATCH_MERGING,
            "Surface Code Patch Merging",
        ),
        (
            PROFILE_TWIST_DEFECT_TRANSVERSAL_CNOT,
            "Twist Defect Transversal CNOT",
        ),
        (
            PROFILE_CRYOGENIC_NON_ABELIAN_BRAID_TRANSDUCTION,
            "Cryogenic Non-Abelian Braid Transduction",
        ),
        (
            PROFILE_TOPOLOGICAL_MAGIC_STATE_INJECTION,
            "Topological Magic State Injection",
        ),
    ];

    let entries: Vec<SnasPatchCalibrationEntry> = (1..=16).map(make_test_snas_node).collect();

    let telemetry: Vec<SnasPatchTelemetryEntry> = (1..=16)
        .map(|i| SnasPatchTelemetryEntry {
            node_id: i,
            patch_merge_fidelity_permille: 992 + (i % 8),
            transversal_gate_fidelity_permille: 990 + (i % 9),
            fault_tolerant_threshold_margin_permille: 100 + (i % 50),
        })
        .collect();

    for (epoch_idx, &(profile_id, label)) in profiles.iter().enumerate() {
        let mut engine = SnasSurfaceSurgeryEngine::new(epoch_idx as u32).with_auth_key(auth_key);

        let (descriptor, wire_bytes) = engine
            .execute_full_snas_lifecycle(
                profile_id,
                &entries,
                &telemetry,
                &tx_master,
                &rx_target,
                (epoch_idx as u32) + 1,
            )
            .unwrap_or_else(|_| panic!("Failed to execute SNAS lifecycle for {label}"));

        assert_eq!(wire_bytes.len(), SNAS_SURFACE_SURGERY_WIRE_LEN);
        assert_eq!(descriptor.magic, SNAS_SURFACE_SURGERY_MAGIC);
        assert_eq!(descriptor.profile_id, profile_id);
        assert_eq!(descriptor.epoch, (epoch_idx as u32) + 1);
        assert_eq!(descriptor.evaluated_patch_nodes_count, 16);
        assert!(descriptor.mean_patch_merge_fidelity_permille >= 950);
        assert!(descriptor.mean_transversal_gate_fidelity_permille >= 950);
        assert!(descriptor.mean_boundary_coupling_conductance_micro_siemens >= 450);
        assert!(descriptor.mean_fault_tolerant_threshold_margin_permille >= 100);
        assert!(descriptor.execution_latency_ns <= MAX_SNAS_LATENCY_NS);

        let parsed = SnasDescriptor::from_wire_bytes(&wire_bytes, &auth_key)
            .unwrap_or_else(|_| panic!("Failed to parse wire bytes for {label}"));
        assert_eq!(parsed, descriptor);
    }
}

#[test]
fn test_integration_stage257_snas_16_point_tamper_matrix() {
    let auth_key = [0x3Cu8; 32];
    let tx_master = [0x01u8; 32];
    let rx_target = [0x02u8; 32];

    let mut engine = SnasSurfaceSurgeryEngine::new(0).with_auth_key(auth_key);
    let entries = vec![
        make_test_snas_node(101),
        make_test_snas_node(102),
        make_test_snas_node(103),
    ];
    let telemetry = vec![
        SnasPatchTelemetryEntry {
            node_id: 101,
            patch_merge_fidelity_permille: 994,
            transversal_gate_fidelity_permille: 991,
            fault_tolerant_threshold_margin_permille: 140,
        },
        SnasPatchTelemetryEntry {
            node_id: 102,
            patch_merge_fidelity_permille: 995,
            transversal_gate_fidelity_permille: 992,
            fault_tolerant_threshold_margin_permille: 150,
        },
        SnasPatchTelemetryEntry {
            node_id: 103,
            patch_merge_fidelity_permille: 996,
            transversal_gate_fidelity_permille: 993,
            fault_tolerant_threshold_margin_permille: 160,
        },
    ];

    let (_desc, wire_bytes) = engine
        .execute_full_snas_lifecycle(
            PROFILE_SURFACE_CODE_PATCH_MERGING,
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
        12,  // Evaluated patch nodes count
        16,  // Mean patch merge fidelity
        20,  // Mean transversal gate fidelity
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
            SnasDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tampered byte at offset {offset} must fail verification"
        );
    }
}

#[test]
fn test_integration_stage257_snas_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnasSurfaceSurgeryEngine::new(10).with_auth_key(auth_key);

    let entries = vec![make_test_snas_node(1)];
    let telemetry = vec![SnasPatchTelemetryEntry {
        node_id: 1,
        patch_merge_fidelity_permille: 995,
        transversal_gate_fidelity_permille: 991,
        fault_tolerant_threshold_margin_permille: 130,
    }];

    // Epoch regression check (requested 10 <= current 10)
    let res = engine.execute_full_snas_lifecycle(
        PROFILE_SURFACE_CODE_PATCH_MERGING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(res.is_err());

    // Valid forward epoch transition
    let res = engine.execute_full_snas_lifecycle(
        PROFILE_SURFACE_CODE_PATCH_MERGING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res.is_ok());

    // Second regression check (requested 11 <= current 11)
    let res2 = engine.execute_full_snas_lifecycle(
        PROFILE_SURFACE_CODE_PATCH_MERGING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res2.is_err());
}
