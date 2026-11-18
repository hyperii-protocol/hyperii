#![forbid(unsafe_code)]
//! # Stage 242: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable High-Altitude Optical Phased Array Mesh Fabric Integration Tests
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/360/397/473, Stage 242
//! - CONF-224 Attestation Gate

use hyperii_hnx::space_ground_cv_opa_mesh_fabric::{
    make_test_haco_node, HacoCvOpaMeshEngine, HacoCvOpaMeshError, HacoDescriptor,
    HacoEmitterCalibrationEntry, HacoPhaseCalibrationTelemetryEntry, FLAG_ALL_HACO_STAGES,
    HACO_CV_OPA_MESH_MAGIC, HACO_CV_OPA_MESH_VERSION, HACO_CV_OPA_MESH_WIRE_LEN,
    MAX_HACO_LATENCY_NS, PROFILE_GEO_SYNCHRONOUS_OPTICAL_EMITTER_ARRAY,
    PROFILE_HAPS_HIGH_ALTITUDE_COHERENT_BEAM_STEERING, PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK,
    PROFILE_MULTI_PLATFORM_DISTRIBUTED_SYNTHETIC_MESH,
};

fn sample_calibration(count: usize) -> Vec<HacoEmitterCalibrationEntry> {
    (0..count)
        .map(|i| HacoEmitterCalibrationEntry {
            emitter_id: i as u32 + 1,
            optical_phase_offset_mrad: 100 + ((i % 16) as u32) * 5,
            emission_wavelength_nm: 1550 + ((i % 8) as u32) * 2,
            thermal_phase_drift_mrad: 10 + ((i % 10) as u32),
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<HacoPhaseCalibrationTelemetryEntry> {
    (0..count)
        .map(|i| HacoPhaseCalibrationTelemetryEntry {
            emitter_id: i as u32 + 1,
            beam_steering_accuracy_urad: 15 + ((i % 12) as u32) * 2,
            phase_coherence_permille: 950 + ((i % 10) as u32) * 4,
            wavefront_piston_error_nm: 25 + ((i % 8) as u32) * 3,
        })
        .collect()
}

#[test]
fn test_stage242_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK,
        PROFILE_HAPS_HIGH_ALTITUDE_COHERENT_BEAM_STEERING,
        PROFILE_GEO_SYNCHRONOUS_OPTICAL_EMITTER_ARRAY,
        PROFILE_MULTI_PLATFORM_DISTRIBUTED_SYNTHETIC_MESH,
    ];

    let auth_key = [0x7Au8; 32];
    let tx_master = make_test_haco_node(0x71);
    let rx_target = make_test_haco_node(0x72);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HacoCvOpaMeshEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_haco_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, HACO_CV_OPA_MESH_MAGIC);
        assert_eq!(desc.version, HACO_CV_OPA_MESH_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HACO_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_emitters_count, 8);
        assert!(desc.mean_beam_steering_accuracy_urad >= 1);
        assert!(desc.mean_phase_coherence_permille >= 800);
        assert!(desc.mean_sidelobe_suppression_db_scaled_100 >= 1000);
        assert!(desc.mean_wavefront_piston_error_nm >= 1);
        assert!(desc.mean_synthetic_aperture_gain_scaled_100 >= 100);
        assert!(desc.mean_mesh_tracking_availability_permille >= 900);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_HACO_LATENCY_NS);

        assert_eq!(wire.len(), HACO_CV_OPA_MESH_WIRE_LEN);

        let decoded =
            HacoDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(decoded.profile_id, desc.profile_id);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}

#[test]
fn test_stage242_tamper_rejection_matrix() {
    let auth_key = [0x66u8; 32];
    let tx_master = make_test_haco_node(0x81);
    let rx_target = make_test_haco_node(0x82);

    let mut engine = HacoCvOpaMeshEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let (_desc, wire) = engine
        .execute_full_haco_lifecycle(
            PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK,
            &calibration,
            &telemetry,
            1,
            &tx_master,
            &rx_target,
        )
        .expect("Lifecycle execution failed");

    // 16-point tamper rejection matrix across various offsets
    let offsets = [
        0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 112, 144, 176, 208, 239,
    ];

    for &offset in &offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let result = HacoDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {}",
            offset
        );
    }
}

#[test]
fn test_stage242_monotonic_epoch_and_edge_cases() {
    let auth_key = [0x99u8; 32];
    let tx_master = make_test_haco_node(0x91);
    let rx_target = make_test_haco_node(0x92);

    let mut engine = HacoCvOpaMeshEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch check (10 -> 10 should fail)
    let res_equal = engine.execute_full_haco_lifecycle(
        PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_equal,
        Err(HacoCvOpaMeshError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Non-monotonic epoch check (10 -> 9 should fail)
    let res_lesser = engine.execute_full_haco_lifecycle(
        PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK,
        &calibration,
        &telemetry,
        9,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_lesser,
        Err(HacoCvOpaMeshError::NonMonotonicEpoch {
            current: 10,
            next: 9
        })
    ));

    // Endpoint collision check
    let res_collision = engine.execute_full_haco_lifecycle(
        PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK,
        &calibration,
        &telemetry,
        11,
        &tx_master,
        &tx_master,
    );
    assert!(matches!(
        res_collision,
        Err(HacoCvOpaMeshError::EndpointIdentityCollision)
    ));
}
