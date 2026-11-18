#![forbid(unsafe_code)]
//! # Stage 243: Cryogenic Superconducting Nanowire Multi-Mode Continuous-Variable Cluster State Generation & Fault-Tolerant Measurement-Based Quantum Computing (MBQC) Engine Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/474, Stage 243
//! - CONF-225 Attestation Gate

use hyperii_crypto::nanowire_cluster_state_mbqc::{
    make_test_snmb_node, SnmbClusterMbqcEngine, SnmbClusterMbqcError,
    SnmbClusterNodeCalibrationEntry, SnmbDescriptor, SnmbHomodyneMeasurementTelemetryEntry,
    FLAG_ALL_SNMB_STAGES, MAX_SNMB_LATENCY_NS, PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
    PROFILE_DISTRIBUTED_MEASUREMENT_BASED_LOGICAL_GATE_ENGINE,
    PROFILE_FAULT_TOLERANT_GKP_ENCODED_CLUSTER_TELEPORTATION,
    PROFILE_TIME_DOMAIN_MULTIPLEXED_CV_CLUSTER_FABRIC, SNMB_CLUSTER_MBQC_MAGIC,
    SNMB_CLUSTER_MBQC_VERSION, SNMB_CLUSTER_MBQC_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<SnmbClusterNodeCalibrationEntry> {
    (0..count)
        .map(|i| SnmbClusterNodeCalibrationEntry {
            node_id: i as u32 + 1,
            squeezing_parameter_scaled_100: 1200 + ((i % 16) as u32) * 10,
            carrier_frequency_ghz: 190 + ((i % 8) as u32),
            optical_phase_offset_mrad: 25 + ((i % 12) as u32) * 5,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SnmbHomodyneMeasurementTelemetryEntry> {
    (0..count)
        .map(|i| SnmbHomodyneMeasurementTelemetryEntry {
            node_id: i as u32 + 1,
            nullifier_variance_sub_shot_noise_permille: 100 + ((i % 10) as u32) * 5,
            homodyne_detection_efficiency_permille: 950 + ((i % 8) as u32) * 4,
            gkp_error_syndrome_permille: 200 + ((i % 6) as u32) * 10,
        })
        .collect()
}

#[test]
fn test_stage243_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
        PROFILE_TIME_DOMAIN_MULTIPLEXED_CV_CLUSTER_FABRIC,
        PROFILE_FAULT_TOLERANT_GKP_ENCODED_CLUSTER_TELEPORTATION,
        PROFILE_DISTRIBUTED_MEASUREMENT_BASED_LOGICAL_GATE_ENGINE,
    ];

    let auth_key = [0x7Bu8; 32];
    let tx_master = make_test_snmb_node(0x51);
    let rx_target = make_test_snmb_node(0x52);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnmbClusterMbqcEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_snmb_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, SNMB_CLUSTER_MBQC_MAGIC);
        assert_eq!(desc.version, SNMB_CLUSTER_MBQC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNMB_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_cluster_nodes_count, 8);
        assert!(desc.mean_nullifier_variance_sub_shot_noise_permille >= 1);
        assert!(desc.mean_homodyne_detection_efficiency_permille >= 800);
        assert!(desc.mean_gkp_error_syndrome_threshold_permille >= 100);
        assert!(desc.mean_logical_bell_fidelity_permille >= 900);
        assert!(desc.mean_mbqc_clock_rate_mhz >= 10);
        assert!(desc.mean_topological_correction_margin_permille >= 10);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_SNMB_LATENCY_NS);

        assert_eq!(wire.len(), SNMB_CLUSTER_MBQC_WIRE_LEN);

        let decoded =
            SnmbDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage243_tamper_rejection_matrix() {
    let auth_key = [0x55u8; 32];
    let tx_master = make_test_snmb_node(0x61);
    let rx_target = make_test_snmb_node(0x62);

    let mut engine = SnmbClusterMbqcEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let (_desc, wire) = engine
        .execute_full_snmb_lifecycle(
            PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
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
        let result = SnmbDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {}",
            offset
        );
    }
}

#[test]
fn test_stage243_monotonic_epoch_and_edge_cases() {
    let auth_key = [0x88u8; 32];
    let tx_master = make_test_snmb_node(0x71);
    let rx_target = make_test_snmb_node(0x72);

    let mut engine = SnmbClusterMbqcEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch check (10 -> 10 should fail)
    let res_equal = engine.execute_full_snmb_lifecycle(
        PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_equal,
        Err(SnmbClusterMbqcError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Non-monotonic epoch check (10 -> 9 should fail)
    let res_lesser = engine.execute_full_snmb_lifecycle(
        PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
        &calibration,
        &telemetry,
        9,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_lesser,
        Err(SnmbClusterMbqcError::NonMonotonicEpoch {
            current: 10,
            next: 9
        })
    ));

    // Endpoint collision check
    let res_collision = engine.execute_full_snmb_lifecycle(
        PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
        &calibration,
        &telemetry,
        11,
        &tx_master,
        &tx_master,
    );
    assert!(matches!(
        res_collision,
        Err(SnmbClusterMbqcError::EndpointIdentityCollision)
    ));
}
