#![forbid(unsafe_code)]
//! Integration Tests for Stage 251: Cryogenic Superconducting Nanowire Topological Anyonic Braiding Quantum Memory Engine (`SNAB`)
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/482
//! - Conformance: CONF-233 (IETF draft-hyperii-core-protocol-03)

use hyperii_crypto::nanowire_topological_anyonic_braiding_memory::{
    make_test_snab_node, SnabAnyonicBraidingEngine, SnabAnyonicBraidingError,
    SnabBraidingTelemetryEntry, SnabDescriptor, MAX_SNAB_LATENCY_NS,
    PROFILE_ANYONIC_FUSION_RULE_SYNDROME_MEASUREMENT,
    PROFILE_CRYOGENIC_TOPOLOGICAL_MEMORY_QUBIT_PROTECTION,
    PROFILE_FAULT_TOLERANT_CLIFFORD_T_UNIVERSAL_GATE_TRANSDUCTION,
    PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING, SNAB_ANYONIC_BRAIDING_MAGIC,
    SNAB_ANYONIC_BRAIDING_WIRE_LEN,
};

#[test]
fn test_snab_all_operational_profiles_lifecycle() {
    let profiles = [
        (PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING, 320, 15000),
        (
            PROFILE_CRYOGENIC_TOPOLOGICAL_MEMORY_QUBIT_PROTECTION,
            450,
            35000,
        ),
        (
            PROFILE_FAULT_TOLERANT_CLIFFORD_T_UNIVERSAL_GATE_TRANSDUCTION,
            280,
            12000,
        ),
        (PROFILE_ANYONIC_FUSION_RULE_SYNDROME_MEASUREMENT, 520, 22000),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_gap, exp_coherence)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine = SnabAnyonicBraidingEngine::new(epoch - 1).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=24).map(make_test_snab_node).collect();
        let telemetry: Vec<_> = (1..=24)
            .map(|i| SnabBraidingTelemetryEntry {
                node_id: i,
                majorana_fidelity_permille: 970 + (i % 6) * 4,
                braiding_phase_error_permille: 10 + (i % 8) * 2,
                fusion_detection_efficiency_permille: 950 + (i % 5) * 8,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snab_lifecycle(
                profile_id, &nodes, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, SNAB_ANYONIC_BRAIDING_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_braiding_nodes_count, 24);
        assert_eq!(desc.mean_topological_gap_energy_microev, exp_gap);
        assert_eq!(desc.mean_qubit_coherence_time_ms, exp_coherence);
        assert!(desc.execution_latency_ns <= MAX_SNAB_LATENCY_NS);

        assert_eq!(wire.len(), SNAB_ANYONIC_BRAIDING_WIRE_LEN);
        let decoded = SnabDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_snab_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnabAnyonicBraidingEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=16).map(make_test_snab_node).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| SnabBraidingTelemetryEntry {
            node_id: i,
            majorana_fidelity_permille: 980,
            braiding_phase_error_permille: 15,
            fusion_detection_efficiency_permille: 965,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snab_lifecycle(
            PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING,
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
        let res = SnabDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_snab_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = SnabAnyonicBraidingEngine::new(10).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=8).map(make_test_snab_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| SnabBraidingTelemetryEntry {
            node_id: i,
            majorana_fidelity_permille: 980,
            braiding_phase_error_permille: 10,
            fusion_detection_efficiency_permille: 970,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 10 when current is 10)
    let res = engine.execute_full_snab_lifecycle(
        PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING,
        &nodes,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert_eq!(
        res.unwrap_err(),
        SnabAnyonicBraidingError::NonMonotonicEpoch {
            current: 10,
            next: 10,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = SnabAnyonicBraidingEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_snab_lifecycle(
        PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING,
        &nodes,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        SnabAnyonicBraidingError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = SnabAnyonicBraidingEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_snab_lifecycle(
        PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        SnabAnyonicBraidingError::EmptyCalibrationEntries
    );
}
