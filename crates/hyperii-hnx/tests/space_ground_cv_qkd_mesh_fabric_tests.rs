#![forbid(unsafe_code)]
//! # Stage 240: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Quantum Key Distribution Mesh Fabric Integration Tests
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/360/397/471, Stage 240
//! - CONF-222 Attestation Gate

use hyperii_hnx::space_ground_cv_qkd_mesh_fabric::{
    make_test_hacv_node, HacvCvQkdMeshError, HacvCvQkdMeshFabricEngine, HacvDescriptor,
    HacvLinkCalibrationEntry, HacvReconciliationTelemetryEntry, FLAG_ALL_HACV_STAGES,
    HACV_CVQKD_MESH_MAGIC, HACV_CVQKD_MESH_VERSION, HACV_CVQKD_MESH_WIRE_LEN, MAX_HACV_LATENCY_NS,
    PROFILE_DEEP_SPACE_MULTI_ORBITAL_CVQKD_FABRIC,
    PROFILE_GEO_CONTINUOUS_VARIABLE_HIGH_ALTITUDE_RELAY,
    PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD,
    PROFILE_MEO_TURBULENCE_COMPENSATED_CVQKD_MESH,
};

fn sample_calibration(count: usize) -> Vec<HacvLinkCalibrationEntry> {
    (0..count)
        .map(|i| HacvLinkCalibrationEntry {
            link_id: i as u32 + 1,
            carrier_wavelength_nm: 1550 + ((i % 16) as u32) * 2,
            modulation_variance_sn_ratio: 4 + ((i % 8) as u32),
            pilot_tone_frequency_khz: 100 + ((i % 12) as u32) * 5,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<HacvReconciliationTelemetryEntry> {
    (0..count)
        .map(|i| HacvReconciliationTelemetryEntry {
            link_id: i as u32 + 1,
            asymptotic_secret_key_rate_kbps: 4500 + ((i % 10) as u32) * 100,
            excess_noise_sub_shot_noise_permille: 10 + ((i % 8) as u32) * 2,
            channel_transmittance_permille: 350 + ((i % 12) as u32) * 15,
        })
        .collect()
}

#[test]
fn test_stage240_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD,
        PROFILE_MEO_TURBULENCE_COMPENSATED_CVQKD_MESH,
        PROFILE_GEO_CONTINUOUS_VARIABLE_HIGH_ALTITUDE_RELAY,
        PROFILE_DEEP_SPACE_MULTI_ORBITAL_CVQKD_FABRIC,
    ];

    let auth_key = [0x8Eu8; 32];
    let tx_master = make_test_hacv_node(0x81);
    let rx_target = make_test_hacv_node(0x82);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HacvCvQkdMeshFabricEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_hacv_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, HACV_CVQKD_MESH_MAGIC);
        assert_eq!(desc.version, HACV_CVQKD_MESH_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HACV_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_links_count, 8);
        assert!(desc.mean_asymptotic_secret_key_rate_kbps >= 1);
        assert!(desc.mean_excess_noise_sub_shot_noise_permille >= 1);
        assert!(desc.mean_channel_transmittance_permille >= 10);
        assert!(desc.mean_reconciliation_efficiency_permille >= 800);
        assert!(desc.mean_scintillation_mitigation_ratio_scaled_100 >= 100);
        assert!(desc.mean_mesh_availability_permille >= 900);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_HACV_LATENCY_NS);

        assert_eq!(wire.len(), HACV_CVQKD_MESH_WIRE_LEN);

        let decoded =
            HacvDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage240_tamper_rejection_matrix() {
    let auth_key = [0x55u8; 32];
    let tx_master = make_test_hacv_node(0x91);
    let rx_target = make_test_hacv_node(0x92);

    let mut engine = HacvCvQkdMeshFabricEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let (_desc, wire) = engine
        .execute_full_hacv_lifecycle(
            PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD,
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
        let result = HacvDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {}",
            offset
        );
    }
}

#[test]
fn test_stage240_monotonic_epoch_and_edge_cases() {
    let auth_key = [0x99u8; 32];
    let tx_master = make_test_hacv_node(0xA1);
    let rx_target = make_test_hacv_node(0xA2);

    let mut engine = HacvCvQkdMeshFabricEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch check (10 -> 10 should fail)
    let res_equal = engine.execute_full_hacv_lifecycle(
        PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_equal,
        Err(HacvCvQkdMeshError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Non-monotonic epoch check (10 -> 9 should fail)
    let res_lesser = engine.execute_full_hacv_lifecycle(
        PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD,
        &calibration,
        &telemetry,
        9,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_lesser,
        Err(HacvCvQkdMeshError::NonMonotonicEpoch {
            current: 10,
            next: 9
        })
    ));

    // Endpoint collision check
    let res_collision = engine.execute_full_hacv_lifecycle(
        PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD,
        &calibration,
        &telemetry,
        11,
        &tx_master,
        &tx_master,
    );
    assert!(matches!(
        res_collision,
        Err(HacvCvQkdMeshError::EndpointIdentityCollision)
    ));
}
