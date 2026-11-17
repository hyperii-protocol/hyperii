#![forbid(unsafe_code)]
//! # Stage 234: Optical Frequency-Bin Entanglement Routing & Quantum Pulse Gate Integration Tests
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/360/397/465, Stage 234
//! - CONF-216 Attestation Gate

use hyperii_hnx::optical_frequency_bin_routing::{
    make_test_ofbe_node, OfbeBinCalibrationEntry, OfbeDescriptor, OfbeRoutingFabricEngine,
    OfbeRoutingFabricError, OfbeTelemetryEntry, FLAG_ALL_OFBE_STAGES, MAX_OFBE_LATENCY_NS,
    OFBE_ROUTING_FABRIC_MAGIC, OFBE_ROUTING_FABRIC_VERSION, OFBE_ROUTING_FABRIC_WIRE_LEN,
    PROFILE_DEEP_SPACE_HIGH_DIMENSIONAL_ENTANGLEMENT_RELAY,
    PROFILE_GEO_FEEDER_INTERSATELLITE_FREQUENCY_COMB_MESH,
    PROFILE_GROUND_STATION_NONLINEAR_PULSE_GATE_FABRIC,
    PROFILE_LEO_GROUND_FREQUENCY_BIN_ENTANGLEMENT_ROUTER,
};

fn sample_calibration(count: usize) -> Vec<OfbeBinCalibrationEntry> {
    (0..count)
        .map(|i| OfbeBinCalibrationEntry {
            bin_index: i as u32 + 1,
            center_frequency_thz_scaled_100: 193_400 + (i as u32) * 50,
            bin_bandwidth_ghz: 40 + ((i % 10) as u32) * 2,
            pump_pulse_width_fs: 200 + ((i % 8) as u32) * 15,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<OfbeTelemetryEntry> {
    (0..count)
        .map(|i| OfbeTelemetryEntry {
            channel_id: i as u32 + 1,
            two_photon_visibility_permille: 970 + ((i % 15) as u32) * 2, // 97.0% to 99.8%
            qpg_conversion_efficiency_permille: 840 + ((i % 10) as u32) * 15, // 84.0% to 97.5%
            inter_bin_crosstalk_db_scaled_100: 3100 + ((i % 20) as u32) * 25, // 31.00 to 35.75 dB
        })
        .collect()
}

#[test]
fn test_stage234_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_GROUND_FREQUENCY_BIN_ENTANGLEMENT_ROUTER,
        PROFILE_GEO_FEEDER_INTERSATELLITE_FREQUENCY_COMB_MESH,
        PROFILE_GROUND_STATION_NONLINEAR_PULSE_GATE_FABRIC,
        PROFILE_DEEP_SPACE_HIGH_DIMENSIONAL_ENTANGLEMENT_RELAY,
    ];

    let auth_key = [0x8Cu8; 32];
    let tx_master = make_test_ofbe_node(0x71);
    let rx_target = make_test_ofbe_node(0x72);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = OfbeRoutingFabricEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_ofbe_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, OFBE_ROUTING_FABRIC_MAGIC);
        assert_eq!(desc.version, OFBE_ROUTING_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_OFBE_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_frequency_bins_count, 8);
        assert!(desc.mean_two_photon_visibility_permille >= 800);
        assert!(desc.mean_qpg_conversion_efficiency_permille >= 600);
        assert!(desc.mean_inter_bin_crosstalk_db_scaled_100 >= 1000);
        assert!(desc.mean_channel_spacing_ghz >= 10);
        assert!(desc.mean_entanglement_dimension >= 1);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_OFBE_LATENCY_NS);

        assert_eq!(wire.len(), OFBE_ROUTING_FABRIC_WIRE_LEN);

        let decoded =
            OfbeDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage234_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_ofbe_node(0xC1);
    let rx_target = make_test_ofbe_node(0xC2);

    let mut engine = OfbeRoutingFabricEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_ofbe_lifecycle(
            PROFILE_LEO_GROUND_FREQUENCY_BIN_ENTANGLEMENT_ROUTER,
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
        12,  // Evaluated frequency bins count
        16,  // Mean two-photon visibility
        20,  // Mean QPG conversion efficiency
        24,  // Mean inter-bin crosstalk
        28,  // Mean channel spacing
        32,  // Mean entanglement dimension
        36,  // Mean routing throughput
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = OfbeDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x33u8; 32];
    let res_wrong_key = OfbeDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(OfbeRoutingFabricError::MacVerificationFailed)
    );
}

#[test]
fn test_stage234_edge_cases_and_monotonicity() {
    let auth_key = [0x55u8; 32];
    let tx_master = make_test_ofbe_node(0xD1);
    let rx_target = make_test_ofbe_node(0xD2);

    let mut engine = OfbeRoutingFabricEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_ofbe_lifecycle(
        PROFILE_LEO_GROUND_FREQUENCY_BIN_ENTANGLEMENT_ROUTER,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(OfbeRoutingFabricError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = OfbeRoutingFabricEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_ofbe_lifecycle(
        PROFILE_LEO_GROUND_FREQUENCY_BIN_ENTANGLEMENT_ROUTER,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(
        err_col,
        Err(OfbeRoutingFabricError::EndpointIdentityCollision)
    );

    // Empty calibration entries
    let mut engine_empty = OfbeRoutingFabricEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_frequency_grid_and_pulse_gates(
        PROFILE_LEO_GROUND_FREQUENCY_BIN_ENTANGLEMENT_ROUTER,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty,
        Err(OfbeRoutingFabricError::EmptyCalibrationEntries)
    );
}
