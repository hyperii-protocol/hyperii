#![forbid(unsafe_code)]
//! # Stage 236: Trans-Atmospheric Coherent Space-to-Ground Hyper-Entangled High-Capacity Routing Mesh Fabric Integration Tests
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/360/397/467, Stage 236
//! - CONF-218 Attestation Gate

use hyperii_hnx::space_ground_hyper_entangled_routing::{
    make_test_hahr_node, HahrChannelCalibrationEntry, HahrDescriptor, HahrHyperTelemetryEntry,
    HahrRoutingError, HahrRoutingFabricEngine, FLAG_ALL_HAHR_STAGES, HAHR_ROUTING_FABRIC_MAGIC,
    HAHR_ROUTING_FABRIC_VERSION, HAHR_ROUTING_FABRIC_WIRE_LEN, MAX_HAHR_LATENCY_NS,
    PROFILE_DEEP_SPACE_LONG_BASELINE_HYPER_ENTANGLED_RELAY,
    PROFILE_GEO_FEEDER_MULTI_BAND_HYPER_ENTANGLEMENT_MESH,
    PROFILE_GROUND_STATION_ADAPTIVE_HYPER_ENTANGLED_SORTING,
    PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING,
};

fn sample_calibration(count: usize) -> Vec<HahrChannelCalibrationEntry> {
    (0..count)
        .map(|i| HahrChannelCalibrationEntry {
            channel_id: i as u32 + 1,
            optical_wavelength_nm: 1550 + ((i % 16) as u32) * 2,
            time_bin_spacing_ps: 200 + ((i % 8) as u32) * 10,
            oam_topological_charge: (i % 4) as u32 + 1,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<HahrHyperTelemetryEntry> {
    (0..count)
        .map(|i| HahrHyperTelemetryEntry {
            channel_id: i as u32 + 1,
            chsh_parameter_scaled_100: 270 + ((i % 8) as u32), // 2.70 to 2.77
            hyper_fidelity_permille: 980 + ((i % 10) as u32) * 2, // 98.0% to 99.8%
            qber_permille: 15 + ((i % 10) as u32),             // 1.5% to 2.4%
        })
        .collect()
}

#[test]
fn test_stage236_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING,
        PROFILE_GEO_FEEDER_MULTI_BAND_HYPER_ENTANGLEMENT_MESH,
        PROFILE_GROUND_STATION_ADAPTIVE_HYPER_ENTANGLED_SORTING,
        PROFILE_DEEP_SPACE_LONG_BASELINE_HYPER_ENTANGLED_RELAY,
    ];

    let auth_key = [0x9Du8; 32];
    let tx_master = make_test_hahr_node(0x61);
    let rx_target = make_test_hahr_node(0x62);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HahrRoutingFabricEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_hahr_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, HAHR_ROUTING_FABRIC_MAGIC);
        assert_eq!(desc.version, HAHR_ROUTING_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAHR_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_channels_count, 8);
        assert!(desc.mean_chsh_parameter_scaled_100 >= 200);
        assert!(desc.mean_hyper_fidelity_permille >= 800);
        assert!(desc.mean_qber_permille <= 110);
        assert!(desc.mean_secret_key_rate_kbps >= 1);
        assert!(desc.mean_entanglement_degrees_of_freedom >= 2);
        assert!(desc.mean_routing_throughput_mbps >= 1000);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_HAHR_LATENCY_NS);

        assert_eq!(wire.len(), HAHR_ROUTING_FABRIC_WIRE_LEN);

        let decoded =
            HahrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage236_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_hahr_node(0xB1);
    let rx_target = make_test_hahr_node(0xB2);

    let mut engine = HahrRoutingFabricEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_hahr_lifecycle(
            PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING,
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
        12,  // Evaluated channels count
        16,  // Mean CHSH parameter
        20,  // Mean hyper fidelity
        24,  // Mean QBER
        28,  // Mean secret key rate
        32,  // Mean degrees of freedom
        36,  // Mean routing throughput
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = HahrDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x33u8; 32];
    let res_wrong_key = HahrDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(res_wrong_key, Err(HahrRoutingError::MacVerificationFailed));
}

#[test]
fn test_stage236_edge_cases_and_monotonicity() {
    let auth_key = [0x55u8; 32];
    let tx_master = make_test_hahr_node(0xE1);
    let rx_target = make_test_hahr_node(0xE2);

    let mut engine = HahrRoutingFabricEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_hahr_lifecycle(
        PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(HahrRoutingError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = HahrRoutingFabricEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_hahr_lifecycle(
        PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(err_col, Err(HahrRoutingError::EndpointIdentityCollision));

    // Empty calibration entries
    let mut engine_empty = HahrRoutingFabricEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_channel_fabric(
        PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(err_empty, Err(HahrRoutingError::EmptyCalibrationEntries));
}
