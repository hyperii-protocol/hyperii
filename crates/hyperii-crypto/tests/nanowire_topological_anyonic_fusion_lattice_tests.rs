#![forbid(unsafe_code)]
//! Integration Tests for Stage 253: Cryogenic Superconducting Nanowire Non-Abelian Anyonic Fusion & Topological Quantum Error Correction Lattice Engine (`SNAF`)
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/484
//! - Conformance: CONF-235 (IETF draft-hyperii-core-protocol-03)

use hyperii_crypto::nanowire_topological_anyonic_fusion_lattice::{
    make_test_snaf_node, SnafAnyonicFusionError, SnafAnyonicFusionLatticeEngine, SnafDescriptor,
    SnafFusionTelemetryEntry, MAX_SNAF_LATENCY_NS, PROFILE_FAULT_TOLERANT_MAGIC_STATE_DISTILLATION,
    PROFILE_FIBONACCI_ANYON_NON_ABELIAN_FUSION, PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION,
    PROFILE_SURFACE_LATTICE_SYNDROME_EXTRACTION, SNAF_ANYONIC_FUSION_MAGIC,
    SNAF_ANYONIC_FUSION_WIRE_LEN,
};

#[test]
fn test_snaf_all_operational_profiles_lifecycle() {
    let profiles = [
        (PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION, 350, 920),
        (PROFILE_FIBONACCI_ANYON_NON_ABELIAN_FUSION, 420, 960),
        (PROFILE_SURFACE_LATTICE_SYNDROME_EXTRACTION, 550, 940),
        (PROFILE_FAULT_TOLERANT_MAGIC_STATE_DISTILLATION, 680, 985),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_margin, exp_purity)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine = SnafAnyonicFusionLatticeEngine::new(epoch - 1).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=24).map(make_test_snaf_node).collect();
        let telemetry: Vec<_> = (1..=24)
            .map(|i| SnafFusionTelemetryEntry {
                node_id: i,
                anyon_fusion_rule_fidelity_permille: 960 + (i % 6) * 5,
                lattice_syndrome_detection_efficiency_permille: 930 + (i % 8) * 6,
                qubit_dephasing_mitigation_permille: 910 + (i % 5) * 8,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snaf_lifecycle(
                profile_id, &nodes, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, SNAF_ANYONIC_FUSION_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_fusion_nodes_count, 24);
        assert_eq!(
            desc.mean_fault_tolerant_threshold_margin_permille,
            exp_margin
        );
        assert_eq!(
            desc.mean_magic_state_distillation_purity_permille,
            exp_purity
        );
        assert!(desc.execution_latency_ns <= MAX_SNAF_LATENCY_NS);

        assert_eq!(wire.len(), SNAF_ANYONIC_FUSION_WIRE_LEN);
        let decoded = SnafDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_snaf_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnafAnyonicFusionLatticeEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=16).map(make_test_snaf_node).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| SnafFusionTelemetryEntry {
            node_id: i,
            anyon_fusion_rule_fidelity_permille: 975,
            lattice_syndrome_detection_efficiency_permille: 955,
            qubit_dephasing_mitigation_permille: 935,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snaf_lifecycle(
            PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION,
            &nodes,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle failed");

    // 16 critical tamper offsets across header, metrics, digests, and MAC
    let tamper_offsets = [0, 3, 4, 5, 6, 7, 8, 12, 16, 20, 40, 48, 80, 112, 144, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = SnafDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_snaf_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = SnafAnyonicFusionLatticeEngine::new(10).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=8).map(make_test_snaf_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| SnafFusionTelemetryEntry {
            node_id: i,
            anyon_fusion_rule_fidelity_permille: 980,
            lattice_syndrome_detection_efficiency_permille: 960,
            qubit_dephasing_mitigation_permille: 940,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 10 when current is 10)
    let res = engine.execute_full_snaf_lifecycle(
        PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION,
        &nodes,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert_eq!(
        res.unwrap_err(),
        SnafAnyonicFusionError::NonMonotonicEpoch {
            current: 10,
            next: 10,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = SnafAnyonicFusionLatticeEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_snaf_lifecycle(
        PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION,
        &nodes,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        SnafAnyonicFusionError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = SnafAnyonicFusionLatticeEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_snaf_lifecycle(
        PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        SnafAnyonicFusionError::EmptyCalibrationEntries
    );
}
