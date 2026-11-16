#![forbid(unsafe_code)]
//! # Stage 230: Space-Ground OAM Feeder Fabric Integration Tests
//!
//! Normative References:
//! - ADR-001/005/011/309/311/360/397/461, Stage 230
//! - CONF-212 Attestation Gate

use hyperii_hnx::space_ground_oam_feeder_fabric::{
    make_test_oamf_node, OamfDescriptor, OamfFeederFabricEngine, OamfFeederFabricError,
    OamfTelemetryEntry, OamfVortexCalibrationEntry, FLAG_ALL_OAMF_STAGES, MAX_OAMF_LATENCY_NS,
    OAMF_FEEDER_FABRIC_MAGIC, OAMF_FEEDER_FABRIC_VERSION, OAMF_FEEDER_FABRIC_WIRE_LEN,
    PROFILE_GEO_FEEDER_DOWNLINK_HIGH_THROUGHPUT_OAM,
    PROFILE_GROUND_STATION_ADAPTIVE_SPIRAL_PHASE_RECOVERY,
    PROFILE_INTER_SATELLITE_CROSS_LINK_OAM_FABRIC,
    PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
};

fn sample_calibration(count: usize) -> Vec<OamfVortexCalibrationEntry> {
    (0..count)
        .map(|i| OamfVortexCalibrationEntry {
            vortex_mode_id: i as u32 + 1,
            topological_charge_encoded: (i as u32 % 8) + 1,
            aperture_diameter_mm: 500 + (i as u32) * 10,
            initial_phase_offset_mrad: 20 + ((i % 10) as u32) * 5,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<OamfTelemetryEntry> {
    (0..count)
        .map(|i| OamfTelemetryEntry {
            beam_index: i as u32 + 1,
            mode_purity_permille: 920 + ((i % 15) as u32) * 5, // 92.0% to 99.0%
            inter_modal_crosstalk_db_scaled_100: 2_200 + ((i % 20) as u32) * 20, // 22.00 to 25.80 dB
            received_optical_snr_cb: 300 + ((i % 10) as u32) * 10,
        })
        .collect()
}

#[test]
fn test_stage230_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
        PROFILE_GEO_FEEDER_DOWNLINK_HIGH_THROUGHPUT_OAM,
        PROFILE_INTER_SATELLITE_CROSS_LINK_OAM_FABRIC,
        PROFILE_GROUND_STATION_ADAPTIVE_SPIRAL_PHASE_RECOVERY,
    ];

    let auth_key = [0x8Du8; 32];
    let tx_master = make_test_oamf_node(0x81);
    let rx_target = make_test_oamf_node(0x82);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = OamfFeederFabricEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_oamf_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, OAMF_FEEDER_FABRIC_MAGIC);
        assert_eq!(desc.version, OAMF_FEEDER_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_OAMF_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_vortex_modes_count, 8);
        assert!(desc.aggregate_feeder_throughput_gbps >= 10);
        assert!(desc.mean_mode_purity_permille >= 700);
        assert!(desc.mean_inter_modal_crosstalk_db_scaled_100 >= 1000);
        assert!(desc.mean_coupling_efficiency_permille >= 500);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_OAMF_LATENCY_NS);

        assert_eq!(wire.len(), OAMF_FEEDER_FABRIC_WIRE_LEN);

        let decoded =
            OamfDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage230_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_oamf_node(0x91);
    let rx_target = make_test_oamf_node(0x92);

    let mut engine = OamfFeederFabricEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_oamf_lifecycle(
            PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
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
        12,  // Evaluated vortex modes count
        16,  // Aggregate throughput
        20,  // Mean mode purity
        24,  // Mean crosstalk
        28,  // Mean spiral wavefront residual
        32,  // Mean scintillation index
        36,  // Mean coupling efficiency
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = OamfDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x22u8; 32];
    let res_wrong_key = OamfDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(OamfFeederFabricError::MacVerificationFailed)
    );
}

#[test]
fn test_stage230_edge_cases_and_monotonicity() {
    let auth_key = [0x77u8; 32];
    let tx_master = make_test_oamf_node(0xA1);
    let rx_target = make_test_oamf_node(0xA2);

    let mut engine = OamfFeederFabricEngine::new(5).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (5 <= 5)
    let err_regress = engine.execute_full_oamf_lifecycle(
        PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
        &calibration,
        &telemetry,
        5,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(OamfFeederFabricError::NonMonotonicEpoch {
            current: 5,
            next: 5
        })
    ));

    // Endpoint identity collision
    let mut engine_col = OamfFeederFabricEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_oamf_lifecycle(
        PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(
        err_col,
        Err(OamfFeederFabricError::EndpointIdentityCollision)
    );

    // Empty calibration entries
    let mut engine_empty_cal = OamfFeederFabricEngine::new(0).with_auth_key(auth_key);
    let err_empty_cal = engine_empty_cal.execute_full_oamf_lifecycle(
        PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
        &[],
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty_cal,
        Err(OamfFeederFabricError::EmptyCalibrationEntries)
    );

    // Empty telemetry entries
    let mut engine_empty_tel = OamfFeederFabricEngine::new(0).with_auth_key(auth_key);
    let err_empty_tel = engine_empty_tel.execute_full_oamf_lifecycle(
        PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
        &calibration,
        &[],
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty_tel,
        Err(OamfFeederFabricError::EmptyTelemetryEntries)
    );

    // Invalid profile ID
    let mut engine_prof = OamfFeederFabricEngine::new(0).with_auth_key(auth_key);
    let err_prof = engine_prof.execute_full_oamf_lifecycle(
        999,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_prof,
        Err(OamfFeederFabricError::InvalidProfileId { profile_id: 999 })
    );

    // Mismatched entry count
    let short_telemetry = sample_telemetry(3);
    let mut engine_mis = OamfFeederFabricEngine::new(0).with_auth_key(auth_key);
    let err_mis = engine_mis.execute_full_oamf_lifecycle(
        PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
        &calibration,
        &short_telemetry,
        1,
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_mis,
        Err(OamfFeederFabricError::MismatchedEntryCount {
            calibration_count: 4,
            telemetry_count: 3,
        })
    );
}
