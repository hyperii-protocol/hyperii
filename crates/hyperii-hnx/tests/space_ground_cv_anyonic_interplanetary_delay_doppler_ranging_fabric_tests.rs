#![forbid(unsafe_code)]

//! Integration Tests for Stage 286: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space Delay-Doppler Multiplexing & Orbital Ranging Mesh Fabric (HAMD)
//! Conformance: CONF-268

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_delay_doppler_ranging_fabric::*;

#[test]
fn integration_stage286_hamd_ranging_mesh_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamdRangingMeshEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_hamd_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| HamdTrajectoryRangingTelemetryEntry {
            node_id: id,
            quadrature_coherence_permille: 920 + id * 5,
            ranging_accuracy_mm: 20 + id * 2,
            delay_spread_ps: 50 + id * 10,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_hamd_lifecycle(
            PROFILE_INTERPLANETARY_DELAY_DOPPLER_TRACKING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_HAMD_LATENCY_NS);

    let decoded =
        HamdDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage286_hamd_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamdRangingMeshEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_hamd_node(1)];
    let telemetry = vec![HamdTrajectoryRangingTelemetryEntry {
        node_id: 1,
        quadrature_coherence_permille: 950,
        ranging_accuracy_mm: 30,
        delay_spread_ps: 80,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_hamd_lifecycle(
        PROFILE_AUTONOMOUS_DEEP_SPACE_SYNCHRONIZATION_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(HamdRangingError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage286_hamd_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamdRangingMeshEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_hamd_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| HamdTrajectoryRangingTelemetryEntry {
            node_id: id,
            quadrature_coherence_permille: 960,
            ranging_accuracy_mm: 40,
            delay_spread_ps: 100,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_hamd_lifecycle(
            PROFILE_CONTINUOUS_VARIABLE_QUADRATURE_MULTIPLEXING,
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
            HamdDescriptor::from_wire_bytes(&corrupted_wire, &auth_key).is_err(),
            "Corrupted byte at index {idx} must be rejected"
        );
    }
}
