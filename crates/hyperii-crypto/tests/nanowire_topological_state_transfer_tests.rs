#![forbid(unsafe_code)]

//! Integration Tests for Stage 287: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Actuator & Topological State Transfer Engine (SNMA)
//! Conformance: CONF-269

use hyperii_crypto::nanowire_topological_state_transfer::*;

#[test]
fn integration_stage287_snma_state_transfer_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmaStateTransferEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_snma_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| SnmaTelemetryEntry {
            node_id: id,
            transfer_fidelity_permille: 960 + id * 3,
            decoherence_rate_ppm: 30 + id * 5,
            loop_cycles: 64 + id * 16,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_snma_lifecycle(
            PROFILE_NON_ABELIAN_BRAID_ACTUATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_SNMA_LATENCY_NS);

    let decoded =
        SnmaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage287_snma_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmaStateTransferEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_snma_node(1)];
    let telemetry = vec![SnmaTelemetryEntry {
        node_id: 1,
        transfer_fidelity_permille: 980,
        decoherence_rate_ppm: 50,
        loop_cycles: 64,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_snma_lifecycle(
        PROFILE_FAULT_TOLERANT_TRANSFER_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(SnmaStateTransferError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage287_snma_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SnmaStateTransferEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_snma_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| SnmaTelemetryEntry {
            node_id: id,
            transfer_fidelity_permille: 975,
            decoherence_rate_ppm: 40,
            loop_cycles: 128,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_snma_lifecycle(
            PROFILE_COHERENT_TOPOLOGICAL_STATE_TRANSFER,
            &calibration,
            &telemetry,
            &tx,
            &rx,
            1,
        )
        .expect("Lifecycle execution should succeed");

    let corruption_indices = [0, 3, 4, 5, 7, 8, 12, 16, 20, 24, 28, 32, 36, 40, 80, 208];

    for &idx in &corruption_indices {
        let mut corrupted_wire = wire;
        corrupted_wire[idx] ^= 0xAA;
        assert!(
            SnmaDescriptor::from_wire_bytes(&corrupted_wire, &auth_key).is_err(),
            "Corrupted byte at index {idx} must be rejected"
        );
    }
}
