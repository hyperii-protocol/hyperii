#![forbid(unsafe_code)]
//! Integration Tests for Stage 256: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Purification Swapping & Distributed Quantum Memory Mesh Fabric (`HAMP`)
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/397/487
//! - Conformance: CONF-238 (IETF draft-hyperii-core-protocol-03)

use hyperii_hnx::space_ground_cv_anyonic_multihop_purification_fabric::{
    make_test_hamp_node, HampCvMultiHopPurificationEngine, HampCvMultiHopPurificationError,
    HampDescriptor, HampMultiHopTelemetryEntry, HAMP_MULTI_HOP_PURIFICATION_MAGIC,
    HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN, MAX_HAMP_LATENCY_NS,
    PROFILE_CROSS_DOMAIN_DISTRIBUTED_QUANTUM_MEMORY_MESH,
    PROFILE_DYNAMIC_ATMOSPHERIC_DECOHERENCE_MITIGATION,
    PROFILE_ORBITAL_CONSTELLATION_TOPOLOGICAL_SWAPPING,
    PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION,
};

#[test]
fn test_hamp_all_operational_profiles_lifecycle() {
    let profiles = [
        (
            PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION,
            2100,
            988,
        ),
        (
            PROFILE_ORBITAL_CONSTELLATION_TOPOLOGICAL_SWAPPING,
            3600,
            993,
        ),
        (
            PROFILE_DYNAMIC_ATMOSPHERIC_DECOHERENCE_MITIGATION,
            2600,
            986,
        ),
        (
            PROFILE_CROSS_DOMAIN_DISTRIBUTED_QUANTUM_MEMORY_MESH,
            5200,
            998,
        ),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_throughput, exp_availability)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine = HampCvMultiHopPurificationEngine::new(epoch - 1).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=20).map(make_test_hamp_node).collect();
        let telemetry: Vec<_> = (1..=20)
            .map(|i| HampMultiHopTelemetryEntry {
                node_id: i,
                purified_state_fidelity_permille: 965 + (i % 8) * 4,
                swapping_success_permille: 940 + (i % 10) * 5,
                multi_hop_propagation_delay_ns: 200 + (i % 6) * 15,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamp_lifecycle(
                profile_id, &nodes, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, HAMP_MULTI_HOP_PURIFICATION_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_hop_nodes_count, 20);
        assert_eq!(desc.mean_multi_hop_throughput_kpps, exp_throughput);
        assert_eq!(
            desc.mean_mesh_entanglement_availability_permille,
            exp_availability
        );
        assert!(desc.execution_latency_ns <= MAX_HAMP_LATENCY_NS);

        assert_eq!(wire.len(), HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN);
        let decoded = HampDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_hamp_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HampCvMultiHopPurificationEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=16).map(make_test_hamp_node).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| HampMultiHopTelemetryEntry {
            node_id: i,
            purified_state_fidelity_permille: 975,
            swapping_success_permille: 960,
            multi_hop_propagation_delay_ns: 220,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hamp_lifecycle(
            PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION,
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
        let res = HampDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_hamp_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = HampCvMultiHopPurificationEngine::new(5).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=8).map(make_test_hamp_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| HampMultiHopTelemetryEntry {
            node_id: i,
            purified_state_fidelity_permille: 970,
            swapping_success_permille: 955,
            multi_hop_propagation_delay_ns: 240,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 5 when current is 5)
    let res = engine.execute_full_hamp_lifecycle(
        PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION,
        &nodes,
        &telemetry,
        &tx_master,
        &rx_target,
        5,
    );
    assert_eq!(
        res.unwrap_err(),
        HampCvMultiHopPurificationError::NonMonotonicEpoch {
            current: 5,
            next: 5,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = HampCvMultiHopPurificationEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_hamp_lifecycle(
        PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION,
        &nodes,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        HampCvMultiHopPurificationError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = HampCvMultiHopPurificationEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_hamp_lifecycle(
        PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        HampCvMultiHopPurificationError::EmptyCalibrationEntries
    );
}
