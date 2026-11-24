#![forbid(unsafe_code)]

//! Integration Tests for Stage 292: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Orbital Ephemeris Carrier Multiplexing & Relativistic Time-Transfer Mesh Fabric (HAMI)
//! Conformance: CONF-274

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_ephemeris_carrier_time_transfer_fabric::*;

#[test]
fn integration_stage292_hami_sync_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamiTimeTransferEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_hami_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| HamiTimeTransferTelemetryEntry {
            node_id: id,
            sync_fidelity_permille: 920 + id * 8,
            time_accuracy_picoseconds: 100 + id * 10,
            relativistic_jitter_femtoseconds: 200 + id * 20,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_hami_lifecycle(
            PROFILE_EPHEMERIS_CARRIER_MULTIPLEXING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_HAMI_LATENCY_NS);

    let decoded =
        HamiDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage292_hami_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamiTimeTransferEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_hami_node(1)];
    let telemetry = vec![HamiTimeTransferTelemetryEntry {
        node_id: 1,
        sync_fidelity_permille: 950,
        time_accuracy_picoseconds: 80,
        relativistic_jitter_femtoseconds: 180,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_hami_lifecycle(
        PROFILE_AUTONOMOUS_INTERPLANETARY_CLOCK_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(HamiTimeTransferError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage292_hami_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamiTimeTransferEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_hami_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| HamiTimeTransferTelemetryEntry {
            node_id: id,
            sync_fidelity_permille: 960,
            time_accuracy_picoseconds: 120,
            relativistic_jitter_femtoseconds: 220,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_hami_lifecycle(
            PROFILE_DEEP_SPACE_TIME_SYNC_MESH,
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
            HamiDescriptor::from_wire_bytes(&corrupted_wire, &auth_key).is_err(),
            "Corrupted byte at index {idx} must be rejected"
        );
    }
}
