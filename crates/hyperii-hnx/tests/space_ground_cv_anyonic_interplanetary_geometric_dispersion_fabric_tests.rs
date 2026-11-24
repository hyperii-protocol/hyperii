#![forbid(unsafe_code)]

//! Integration Tests for Stage 288: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space Geometric Wavefront Guiding & Relativistic Dispersion Correction Mesh Fabric (HAMG)
//! Conformance: CONF-270

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_geometric_dispersion_fabric::*;

#[test]
fn integration_stage288_hamg_guiding_mesh_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamgGuidingMeshEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_hamg_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| HamgDispersionTelemetryEntry {
            node_id: id,
            wavefront_strehl_permille: 920 + id * 5,
            dispersion_ppm: 20 + id * 10,
            turbulence_correlation_ms: 10 + id * 2,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_hamg_lifecycle(
            PROFILE_GEOMETRIC_WAVEFRONT_GUIDING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_HAMG_LATENCY_NS);

    let decoded =
        HamgDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage288_hamg_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamgGuidingMeshEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_hamg_node(1)];
    let telemetry = vec![HamgDispersionTelemetryEntry {
        node_id: 1,
        wavefront_strehl_permille: 950,
        dispersion_ppm: 30,
        turbulence_correlation_ms: 25,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_hamg_lifecycle(
        PROFILE_AUTONOMOUS_INTERPLANETARY_FABRIC_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(HamgGuidingError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage288_hamg_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamgGuidingMeshEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_hamg_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| HamgDispersionTelemetryEntry {
            node_id: id,
            wavefront_strehl_permille: 960,
            dispersion_ppm: 40,
            turbulence_correlation_ms: 18,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_hamg_lifecycle(
            PROFILE_CONTINUOUS_VARIABLE_TOPOLOGICAL_STABILIZATION,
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
            HamgDescriptor::from_wire_bytes(&corrupted_wire, &auth_key).is_err(),
            "Corrupted byte at index {idx} must be rejected"
        );
    }
}
