#![forbid(unsafe_code)]

//! Integration Tests for Stage 290: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Spatial Multiplexing & Orbital Diversity Routing Mesh Fabric (HAMH)
//! Conformance: CONF-272

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_spatial_multiplexing_diversity_fabric::*;

#[test]
fn integration_stage290_hamh_spatial_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamhSpatialMeshEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_hamh_channel).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| HamhDiversityTelemetryEntry {
            channel_id: id,
            spatial_fidelity_permille: 920 + id * 8,
            diversity_gain_mdb: 5_000 + id * 500,
            optical_throughput_mbps: 100_000 + id * 50_000,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_hamh_lifecycle(
            PROFILE_SPATIAL_MULTIPLEXING_DIVERSITY_FABRIC,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_channels_count, 8);
    assert!(desc.execution_latency_ns <= MAX_HAMH_LATENCY_NS);

    let decoded =
        HamhDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage290_hamh_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamhSpatialMeshEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_hamh_channel(1)];
    let telemetry = vec![HamhDiversityTelemetryEntry {
        channel_id: 1,
        spatial_fidelity_permille: 950,
        diversity_gain_mdb: 8_000,
        optical_throughput_mbps: 200_000,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_hamh_lifecycle(
        PROFILE_AUTONOMOUS_INTERPLANETARY_SPATIAL_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(HamhSpatialError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage290_hamh_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamhSpatialMeshEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_hamh_channel).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| HamhDiversityTelemetryEntry {
            channel_id: id,
            spatial_fidelity_permille: 960,
            diversity_gain_mdb: 10_000,
            optical_throughput_mbps: 500_000,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_hamh_lifecycle(
            PROFILE_DEEP_SPACE_HIGH_THROUGHPUT_MESH,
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
            HamhDescriptor::from_wire_bytes(&corrupted_wire, &auth_key).is_err(),
            "Corrupted byte at index {idx} must be rejected"
        );
    }
}
