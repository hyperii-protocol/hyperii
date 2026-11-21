#![forbid(unsafe_code)]
//! Integration Tests for Stage 255: Cryogenic Superconducting Nanowire Topological Anyonic Defect Lattice & Homological Quantum Memory Preservation Engine (`SNAD`)
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/486
//! - Conformance: CONF-237 (IETF draft-hyperii-core-protocol-03)

use hyperii_crypto::nanowire_topological_anyonic_defect_lattice::{
    make_test_snad_node, SnadAnyonicDefectError, SnadAnyonicDefectLatticeEngine,
    SnadDefectTelemetryEntry, SnadDescriptor, MAX_SNAD_LATENCY_NS,
    PROFILE_CRYOGENIC_LATTICE_SURGERY_COMPUTATION, PROFILE_FAULT_TOLERANT_SYNDROME_EXTRACTION_CODE,
    PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING, PROFILE_MAJORANA_TWIST_DEFECT_PRESERVATION,
    SNAD_DEFECT_LATTICE_MAGIC, SNAD_DEFECT_LATTICE_WIRE_LEN,
};

#[test]
fn test_snad_all_operational_profiles_lifecycle() {
    let profiles = [
        (PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING, 965),
        (PROFILE_MAJORANA_TWIST_DEFECT_PRESERVATION, 985),
        (PROFILE_CRYOGENIC_LATTICE_SURGERY_COMPUTATION, 975),
        (PROFILE_FAULT_TOLERANT_SYNDROME_EXTRACTION_CODE, 992),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_leakage)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine = SnadAnyonicDefectLatticeEngine::new(epoch - 1).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=24).map(make_test_snad_node).collect();
        let telemetry: Vec<_> = (1..=24)
            .map(|i| SnadDefectTelemetryEntry {
                node_id: i,
                defect_preservation_fidelity_permille: 965 + (i % 6) * 5,
                syndrome_measurement_fidelity_permille: 940 + (i % 8) * 6,
                leakage_suppression_permille: 930 + (i % 5) * 8,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snad_lifecycle(
                profile_id, &nodes, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, SNAD_DEFECT_LATTICE_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_defect_nodes_count, 24);
        assert_eq!(desc.mean_leakage_suppression_permille, exp_leakage);
        assert!(desc.execution_latency_ns <= MAX_SNAD_LATENCY_NS);

        assert_eq!(wire.len(), SNAD_DEFECT_LATTICE_WIRE_LEN);
        let decoded = SnadDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_snad_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnadAnyonicDefectLatticeEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=16).map(make_test_snad_node).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| SnadDefectTelemetryEntry {
            node_id: i,
            defect_preservation_fidelity_permille: 980,
            syndrome_measurement_fidelity_permille: 960,
            leakage_suppression_permille: 970,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snad_lifecycle(
            PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING,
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
        let res = SnadDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_snad_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = SnadAnyonicDefectLatticeEngine::new(10).with_auth_key(auth_key);

    let nodes: Vec<_> = (1..=8).map(make_test_snad_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| SnadDefectTelemetryEntry {
            node_id: i,
            defect_preservation_fidelity_permille: 975,
            syndrome_measurement_fidelity_permille: 955,
            leakage_suppression_permille: 965,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 10 when current is 10)
    let res = engine.execute_full_snad_lifecycle(
        PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING,
        &nodes,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert_eq!(
        res.unwrap_err(),
        SnadAnyonicDefectError::NonMonotonicEpoch {
            current: 10,
            next: 10,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = SnadAnyonicDefectLatticeEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_snad_lifecycle(
        PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING,
        &nodes,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        SnadAnyonicDefectError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = SnadAnyonicDefectLatticeEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_snad_lifecycle(
        PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        SnadAnyonicDefectError::EmptyCalibrationEntries
    );
}
