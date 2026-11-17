#![forbid(unsafe_code)]
//! # Stage 239: Superconducting Nanowire Multi-Mode Squeezed Light Tomography Engine Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/470, Stage 239
//! - CONF-221 Attestation Gate

use hyperii_crypto::nanowire_squeezed_light_tomography::{
    make_test_snst_node, SnstDescriptor, SnstModeCalibrationEntry, SnstSqueezingTelemetryEntry,
    SnstTomographyEngine, SnstTomographyError, FLAG_ALL_SNST_STAGES, MAX_SNST_LATENCY_NS,
    PROFILE_CONTINUOUS_VARIABLE_CLUSTER_SQUEEZED_TOMOGRAPHY,
    PROFILE_DUAL_MODE_ENTANGLED_SQUEEZED_NANOWIRE_ANALYSIS,
    PROFILE_MULTI_MODE_FREQUENCY_COMB_SQUEEZED_TOMOGRAPHY,
    PROFILE_SINGLE_MODE_VACUUM_SQUEEZED_NANOWIRE_TOMOGRAPHY, SNST_SQUEEZED_ENGINE_MAGIC,
    SNST_SQUEEZED_ENGINE_VERSION, SNST_SQUEEZED_ENGINE_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<SnstModeCalibrationEntry> {
    (0..count)
        .map(|i| SnstModeCalibrationEntry {
            mode_id: i as u32 + 1,
            optical_frequency_thz: 190 + ((i % 10) as u32),
            local_oscillator_power_uw: 5000 + ((i % 8) as u32) * 50,
            homodyne_clearance_scaled_100: 1500 + ((i % 12) as u32) * 10,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SnstSqueezingTelemetryEntry> {
    (0..count)
        .map(|i| SnstSqueezingTelemetryEntry {
            mode_id: i as u32 + 1,
            squeezing_factor_scaled_100: 1200 + ((i % 10) as u32) * 15,
            anti_squeezing_factor_scaled_100: 1800 + ((i % 8) as u32) * 20,
            wigner_negativity_volume_permille: 400 + ((i % 6) as u32) * 10,
        })
        .collect()
}

#[test]
fn test_stage239_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_SINGLE_MODE_VACUUM_SQUEEZED_NANOWIRE_TOMOGRAPHY,
        PROFILE_DUAL_MODE_ENTANGLED_SQUEEZED_NANOWIRE_ANALYSIS,
        PROFILE_MULTI_MODE_FREQUENCY_COMB_SQUEEZED_TOMOGRAPHY,
        PROFILE_CONTINUOUS_VARIABLE_CLUSTER_SQUEEZED_TOMOGRAPHY,
    ];

    let auth_key = [0x7Bu8; 32];
    let tx_master = make_test_snst_node(0x61);
    let rx_target = make_test_snst_node(0x62);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnstTomographyEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_snst_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, SNST_SQUEEZED_ENGINE_MAGIC);
        assert_eq!(desc.version, SNST_SQUEEZED_ENGINE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNST_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_modes_count, 8);
        assert!(desc.mean_squeezing_factor_scaled_100 >= 100);
        assert!(desc.mean_anti_squeezing_factor_scaled_100 >= 100);
        assert!(desc.mean_wigner_negativity_volume_permille >= 100);
        assert!(desc.mean_quadrature_variance_permille >= 100);
        assert!(desc.mean_quantum_efficiency_permille >= 700);
        assert!(desc.mean_reconstruction_fidelity_permille >= 800);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_SNST_LATENCY_NS);

        assert_eq!(wire.len(), SNST_SQUEEZED_ENGINE_WIRE_LEN);

        let decoded =
            SnstDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage239_tamper_rejection_matrix() {
    let auth_key = [0x42u8; 32];
    let tx_master = make_test_snst_node(0x71);
    let rx_target = make_test_snst_node(0x72);

    let mut engine = SnstTomographyEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let (_desc, wire) = engine
        .execute_full_snst_lifecycle(
            PROFILE_SINGLE_MODE_VACUUM_SQUEEZED_NANOWIRE_TOMOGRAPHY,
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
        tampered[offset] ^= 0x55;
        let result = SnstDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {}",
            offset
        );
    }
}

#[test]
fn test_stage239_monotonic_epoch_and_edge_cases() {
    let auth_key = [0x33u8; 32];
    let tx_master = make_test_snst_node(0x81);
    let rx_target = make_test_snst_node(0x82);

    let mut engine = SnstTomographyEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch check (10 -> 10 should fail)
    let res_equal = engine.execute_full_snst_lifecycle(
        PROFILE_SINGLE_MODE_VACUUM_SQUEEZED_NANOWIRE_TOMOGRAPHY,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_equal,
        Err(SnstTomographyError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Non-monotonic epoch check (10 -> 9 should fail)
    let res_lesser = engine.execute_full_snst_lifecycle(
        PROFILE_SINGLE_MODE_VACUUM_SQUEEZED_NANOWIRE_TOMOGRAPHY,
        &calibration,
        &telemetry,
        9,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_lesser,
        Err(SnstTomographyError::NonMonotonicEpoch {
            current: 10,
            next: 9
        })
    ));

    // Endpoint collision check
    let res_collision = engine.execute_full_snst_lifecycle(
        PROFILE_SINGLE_MODE_VACUUM_SQUEEZED_NANOWIRE_TOMOGRAPHY,
        &calibration,
        &telemetry,
        11,
        &tx_master,
        &tx_master,
    );
    assert!(matches!(
        res_collision,
        Err(SnstTomographyError::EndpointIdentityCollision)
    ));
}
