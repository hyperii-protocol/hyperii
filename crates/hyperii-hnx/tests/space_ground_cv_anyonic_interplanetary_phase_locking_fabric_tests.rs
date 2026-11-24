#![forbid(unsafe_code)]

//! Integration Tests for Stage 282: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Flux Optical Phase Locking & Quantum Coherence Stabilization Mesh Fabric (HAML)
//! Conformance: CONF-264

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_phase_locking_fabric::*;

#[test]
fn integration_stage282_haml_phase_locking_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamlPhaseLockEngine::new(50).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=8).map(make_test_haml_node).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|id| HamlPhaseLockTelemetryEntry {
            node_id: id,
            optical_flux_photons_sec: 10_000_000 + id * 1_000_000,
            quadrature_phase_error_urad: 30 + id * 2,
            residual_phase_jitter_femtoseconds: 100 + id * 10,
        })
        .collect();

    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];

    let (desc, wire) = engine
        .execute_full_haml_lifecycle(
            PROFILE_INTERPLANETARY_OPTICAL_PHASE_LOCKED_LOOP,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            51,
        )
        .expect("Full lifecycle execution should succeed");

    assert_eq!(desc.evaluated_lock_nodes_count, 8);
    assert!(desc.execution_latency_ns <= MAX_HAML_LATENCY_NS);

    let decoded =
        HamlDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage282_haml_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamlPhaseLockEngine::new(100).with_auth_key(auth_key);

    let calibration = vec![make_test_haml_node(1)];
    let telemetry = vec![HamlPhaseLockTelemetryEntry {
        node_id: 1,
        optical_flux_photons_sec: 5_000_000,
        quadrature_phase_error_urad: 50,
        residual_phase_jitter_femtoseconds: 200,
    }];

    let tx = [0x01u8; 32];
    let rx = [0x02u8; 32];

    let res = engine.execute_full_haml_lifecycle(
        PROFILE_DEEP_SPACE_PHASE_STABILITY_DIRECTOR,
        &calibration,
        &telemetry,
        &tx,
        &rx,
        100, // Stale epoch <= 100
    );

    match res {
        Err(HamlPhaseLockError::NonMonotonicEpoch { current, attempted }) => {
            assert_eq!(current, 100);
            assert_eq!(attempted, 100);
        }
        other => panic!("Expected NonMonotonicEpoch error, got: {other:?}"),
    }
}

#[test]
fn integration_stage282_haml_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HamlPhaseLockEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<_> = (1..=4).map(make_test_haml_node).collect();
    let telemetry: Vec<_> = (1..=4)
        .map(|id| HamlPhaseLockTelemetryEntry {
            node_id: id,
            optical_flux_photons_sec: 20_000_000,
            quadrature_phase_error_urad: 40,
            residual_phase_jitter_femtoseconds: 150,
        })
        .collect();

    let tx = [0x77u8; 32];
    let rx = [0x88u8; 32];

    let (_desc, wire) = engine
        .execute_full_haml_lifecycle(
            PROFILE_RELATIVISTIC_DOPPLER_TRACKING_FILTER,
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
            HamlDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
            "Tamper at byte offset {offset} must trigger rejection"
        );
    }
}
