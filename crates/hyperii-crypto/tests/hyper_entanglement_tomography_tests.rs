#![forbid(unsafe_code)]
//! # Stage 235: Cryogenic Superconducting Nanowire Multiplexed Polarization-Entangled Hyper-Entanglement Tomography Engine Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/466, Stage 235
//! - CONF-217 Attestation Gate

use hyperii_crypto::hyper_entanglement_tomography::{
    make_test_snht_node, SnhtBasisCalibrationEntry, SnhtCoincidenceTelemetryEntry, SnhtDescriptor,
    SnhtTomographyEngine, SnhtTomographyError, FLAG_ALL_SNHT_STAGES, MAX_SNHT_LATENCY_NS,
    PROFILE_ORBITAL_ANGULAR_MOMENTUM_POLARIZATION_HYPER_ENTANGLEMENT,
    PROFILE_POLARIZATION_FREQUENCY_BIN_HYPER_ENTANGLEMENT,
    PROFILE_POLARIZATION_TIME_BIN_HYPER_ENTANGLEMENT,
    PROFILE_SUB_KELVIN_HIGH_DIMENSIONAL_CLUSTER_STATE_TOMOGRAPHY, SNHT_TOMOGRAPHY_ENGINE_MAGIC,
    SNHT_TOMOGRAPHY_ENGINE_VERSION, SNHT_TOMOGRAPHY_ENGINE_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<SnhtBasisCalibrationEntry> {
    (0..count)
        .map(|i| SnhtBasisCalibrationEntry {
            setting_id: i as u32 + 1,
            polarization_angle_mrad: 785 + ((i % 16) as u32) * 45,
            phase_shifter_setting_mrad: 1570 + ((i % 8) as u32) * 90,
            interferometer_delay_ps: 200 + ((i % 12) as u32) * 5,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SnhtCoincidenceTelemetryEntry> {
    (0..count)
        .map(|i| SnhtCoincidenceTelemetryEntry {
            channel_id: i as u32 + 1,
            coincidence_counts_cps: 50_000 + ((i % 10) as u32) * 500,
            accidental_counts_cps: 240 + ((i % 8) as u32) * 5,
            jitter_ps: 14 + ((i % 6) as u32),
        })
        .collect()
}

#[test]
fn test_stage235_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_POLARIZATION_TIME_BIN_HYPER_ENTANGLEMENT,
        PROFILE_POLARIZATION_FREQUENCY_BIN_HYPER_ENTANGLEMENT,
        PROFILE_ORBITAL_ANGULAR_MOMENTUM_POLARIZATION_HYPER_ENTANGLEMENT,
        PROFILE_SUB_KELVIN_HIGH_DIMENSIONAL_CLUSTER_STATE_TOMOGRAPHY,
    ];

    let auth_key = [0x6Au8; 32];
    let tx_master = make_test_snht_node(0x41);
    let rx_target = make_test_snht_node(0x42);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnhtTomographyEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_snht_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, SNHT_TOMOGRAPHY_ENGINE_MAGIC);
        assert_eq!(desc.version, SNHT_TOMOGRAPHY_ENGINE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNHT_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_basis_settings_count, 8);
        assert!(desc.mean_hyper_entanglement_fidelity_permille >= 800);
        assert!(desc.mean_state_purity_permille >= 750);
        assert!(desc.mean_concurrence_permille >= 700);
        assert!(desc.mean_timing_jitter_ps >= 1);
        assert!(desc.mean_car_ratio_scaled_100 >= 100);
        assert!(desc.mean_quantum_efficiency_permille >= 900);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_SNHT_LATENCY_NS);

        assert_eq!(wire.len(), SNHT_TOMOGRAPHY_ENGINE_WIRE_LEN);

        let decoded =
            SnhtDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage235_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_snht_node(0x83);
    let rx_target = make_test_snht_node(0x84);

    let mut engine = SnhtTomographyEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_snht_lifecycle(
            PROFILE_POLARIZATION_TIME_BIN_HYPER_ENTANGLEMENT,
            &calibration,
            &telemetry,
            1,
            &tx_master,
            &rx_target,
        )
        .expect("Lifecycle failure");

    let tamper_offsets = [
        0,   // Magic byte 0
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Evaluated basis settings count
        16,  // Mean hyper-entanglement fidelity
        20,  // Mean state purity
        24,  // Mean concurrence
        28,  // Mean timing jitter
        32,  // Mean CAR ratio
        36,  // Mean quantum efficiency
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = SnhtDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x44u8; 32];
    let res_wrong_key = SnhtDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(SnhtTomographyError::MacVerificationFailed)
    );
}

#[test]
fn test_stage235_edge_cases_and_monotonicity() {
    let auth_key = [0x42u8; 32];
    let tx_master = make_test_snht_node(0x93);
    let rx_target = make_test_snht_node(0x94);

    let mut engine = SnhtTomographyEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_snht_lifecycle(
        PROFILE_POLARIZATION_TIME_BIN_HYPER_ENTANGLEMENT,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(SnhtTomographyError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = SnhtTomographyEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_snht_lifecycle(
        PROFILE_POLARIZATION_TIME_BIN_HYPER_ENTANGLEMENT,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(err_col, Err(SnhtTomographyError::EndpointIdentityCollision));

    // Empty calibration entries
    let mut engine_empty = SnhtTomographyEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_basis_array_and_calibration(
        PROFILE_POLARIZATION_TIME_BIN_HYPER_ENTANGLEMENT,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(err_empty, Err(SnhtTomographyError::EmptyCalibrationEntries));
}
