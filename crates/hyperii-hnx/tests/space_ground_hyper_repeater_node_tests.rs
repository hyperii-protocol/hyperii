#![forbid(unsafe_code)]
//! # Stage 238: Trans-Atmospheric Coherent Space-to-Ground High-Dimensional Hyper-Entangled Quantum Repeater Node Fabric Integration Tests
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/360/397/469, Stage 238
//! - CONF-220 Attestation Gate

use hyperii_hnx::space_ground_hyper_repeater_node::{
    make_test_haqr_node, HaqrDescriptor, HaqrNodeCalibrationEntry, HaqrPurificationTelemetryEntry,
    HaqrRepeaterError, HaqrRepeaterNodeFabricEngine, FLAG_ALL_HAQR_STAGES,
    HAQR_REPEATER_FABRIC_MAGIC, HAQR_REPEATER_FABRIC_VERSION, HAQR_REPEATER_FABRIC_WIRE_LEN,
    MAX_HAQR_LATENCY_NS, PROFILE_DEEP_SPACE_INTERPLANETARY_MULTI_HOP_REPEATER,
    PROFILE_GEO_SYNCHRONOUS_LONG_COHERENCE_QUANTUM_MEMORY,
    PROFILE_GROUND_STATION_ADAPTIVE_BELL_STATE_PURIFICATION,
    PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER,
};

fn sample_calibration(count: usize) -> Vec<HaqrNodeCalibrationEntry> {
    (0..count)
        .map(|i| HaqrNodeCalibrationEntry {
            node_id: i as u32 + 1,
            optical_wavelength_nm: 1550 + ((i % 16) as u32) * 2,
            memory_storage_time_us: 1000 + ((i % 8) as u32) * 200,
            purification_rounds: (i % 4) as u32 + 2,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<HaqrPurificationTelemetryEntry> {
    (0..count)
        .map(|i| HaqrPurificationTelemetryEntry {
            node_id: i as u32 + 1,
            entanglement_swap_fidelity_permille: 980 + ((i % 10) as u32) * 2,
            purification_gain_scaled_100: 230 + ((i % 8) as u32) * 10,
            quantum_memory_coherence_us: 50_000 + ((i % 12) as u32) * 1000,
        })
        .collect()
}

#[test]
fn test_stage238_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER,
        PROFILE_GEO_SYNCHRONOUS_LONG_COHERENCE_QUANTUM_MEMORY,
        PROFILE_GROUND_STATION_ADAPTIVE_BELL_STATE_PURIFICATION,
        PROFILE_DEEP_SPACE_INTERPLANETARY_MULTI_HOP_REPEATER,
    ];

    let auth_key = [0x8Eu8; 32];
    let tx_master = make_test_haqr_node(0x71);
    let rx_target = make_test_haqr_node(0x72);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HaqrRepeaterNodeFabricEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_haqr_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, HAQR_REPEATER_FABRIC_MAGIC);
        assert_eq!(desc.version, HAQR_REPEATER_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAQR_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_nodes_count, 8);
        assert!(desc.mean_swap_fidelity_permille >= 800);
        assert!(desc.mean_purification_gain_scaled_100 >= 100);
        assert!(desc.mean_memory_coherence_time_us >= 10);
        assert!(desc.mean_secret_key_rate_kbps >= 1);
        assert!(desc.mean_entanglement_degrees_of_freedom >= 2);
        assert!(desc.mean_repeater_throughput_mbps >= 1000);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_HAQR_LATENCY_NS);

        assert_eq!(wire.len(), HAQR_REPEATER_FABRIC_WIRE_LEN);

        let decoded =
            HaqrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage238_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_haqr_node(0xC1);
    let rx_target = make_test_haqr_node(0xC2);

    let mut engine = HaqrRepeaterNodeFabricEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_haqr_lifecycle(
            PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER,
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
        12,  // Evaluated nodes count
        16,  // Mean swap fidelity
        20,  // Mean purification gain
        24,  // Mean memory coherence time
        28,  // Mean secret key rate
        32,  // Mean degrees of freedom
        36,  // Mean repeater throughput
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = HaqrDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x33u8; 32];
    let res_wrong_key = HaqrDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(res_wrong_key, Err(HaqrRepeaterError::MacVerificationFailed));
}

#[test]
fn test_stage238_edge_cases_and_monotonicity() {
    let auth_key = [0x55u8; 32];
    let tx_master = make_test_haqr_node(0xF1);
    let rx_target = make_test_haqr_node(0xF2);

    let mut engine = HaqrRepeaterNodeFabricEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_haqr_lifecycle(
        PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(HaqrRepeaterError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = HaqrRepeaterNodeFabricEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_haqr_lifecycle(
        PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(err_col, Err(HaqrRepeaterError::EndpointIdentityCollision));

    // Empty calibration entries
    let mut engine_empty = HaqrRepeaterNodeFabricEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_repeater_topology(
        PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(err_empty, Err(HaqrRepeaterError::EmptyCalibrationEntries));
}
