#![forbid(unsafe_code)]

//! Integration Tests for Stage 284: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Autonomous Quantum Constellation Ephemeris Tracking & Relativistic Trajectory Stabilization Fabric (HAMT)
//! Conformance: CONF-266

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_ephemeris_trajectory_fabric::*;

#[test]
fn integration_stage284_hamt_ephemeris_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamtEphemerisEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_hamt_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| HamtTrajectoryTelemetryEntry {
            node_id: id,
            optical_flux_photons_sec: 10_000_000 + id * 1_000_000,
            positioning_accuracy_mm: 20 + id * 2,
            velocity_drift_mm_per_sec: 10 + id,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_hamt_lifecycle(
            PROFILE_INTERPLANETARY_AUTONOMOUS_EPHEMERIS_TRACKING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_HAMT_LATENCY_NS);

    let decoded =
        HamtDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage284_hamt_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamtEphemerisEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_hamt_node(1)];
    let telemetry = vec![HamtTrajectoryTelemetryEntry {
        node_id: 1,
        optical_flux_photons_sec: 5_000_000,
        positioning_accuracy_mm: 30,
        velocity_drift_mm_per_sec: 20,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_hamt_lifecycle(
        PROFILE_CONSTELLATION_TRAJECTORY_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(HamtEphemerisError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage284_hamt_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamtEphemerisEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_hamt_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| HamtTrajectoryTelemetryEntry {
            node_id: id,
            optical_flux_photons_sec: 20_000_000,
            positioning_accuracy_mm: 25,
            velocity_drift_mm_per_sec: 15,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_hamt_lifecycle(
            PROFILE_DEEP_SPACE_ORBITAL_DRIFT_FILTER,
            &calibration,
            &telemetry,
            &tx,
            &rx,
            1,
        )
        .expect("Baseline execution should succeed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 210];
    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        assert!(
            HamtDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
            "Tamper at byte offset {offset} must trigger rejection"
        );
    }
}
