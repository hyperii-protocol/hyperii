#![forbid(unsafe_code)]
//! # Stage 233: Cryogenic Multi-Element Superconducting Nanowire PNR Quantum State Analyzer Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/464, Stage 233
//! - CONF-215 Attestation Gate

use hyperii_crypto::nanowire_pnr_state_analyzer::{
    make_test_snpn_node, SnpnDescriptor, SnpnElementCalibrationEntry, SnpnStateAnalyzerEngine,
    SnpnStateAnalyzerError, SnpnTelemetryEntry, FLAG_ALL_SNPN_STAGES, MAX_SNPN_LATENCY_NS,
    PROFILE_SPATIALLY_MULTIPLEXED_MONOLITHIC_PNR_TREE,
    PROFILE_SUB_KELVIN_HIGH_DYNAMIC_RANGE_PNR_ANALYZER,
    PROFILE_SUPERCONDUCTING_MICROSTRIP_TRANSMISSION_PNR,
    PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY, SNPN_PNR_ANALYZER_MAGIC, SNPN_PNR_ANALYZER_VERSION,
    SNPN_PNR_ANALYZER_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<SnpnElementCalibrationEntry> {
    (0..count)
        .map(|i| SnpnElementCalibrationEntry {
            element_id: i as u32 + 1,
            bias_current_microamp: 20 + ((i % 15) as u32),
            switch_inductance_ph: 140 + (i as u32) * 5,
            reset_time_ps: 280 + ((i % 10) as u32) * 10,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SnpnTelemetryEntry> {
    (0..count)
        .map(|i| SnpnTelemetryEntry {
            channel_id: i as u32 + 1,
            fock_state_fidelity_permille: 975 + ((i % 12) as u32) * 2, // 97.5% to 99.7%
            dark_count_cps: 3 + ((i % 5) as u32),
            jitter_ps: 11 + ((i % 8) as u32),
        })
        .collect()
}

#[test]
fn test_stage233_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY,
        PROFILE_SPATIALLY_MULTIPLEXED_MONOLITHIC_PNR_TREE,
        PROFILE_SUPERCONDUCTING_MICROSTRIP_TRANSMISSION_PNR,
        PROFILE_SUB_KELVIN_HIGH_DYNAMIC_RANGE_PNR_ANALYZER,
    ];

    let auth_key = [0x7Au8; 32];
    let tx_master = make_test_snpn_node(0x31);
    let rx_target = make_test_snpn_node(0x32);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnpnStateAnalyzerEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_snpn_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, SNPN_PNR_ANALYZER_MAGIC);
        assert_eq!(desc.version, SNPN_PNR_ANALYZER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNPN_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_elements_count, 8);
        assert!(desc.mean_pnr_fidelity_permille >= 800);
        assert!(desc.max_resolvable_photon_number >= 2);
        assert!(desc.mean_timing_jitter_ps >= 1);
        assert!(desc.mean_dynamic_range_db_scaled_100 >= 1000);
        assert!(desc.mean_quantum_efficiency_permille >= 900);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_SNPN_LATENCY_NS);

        assert_eq!(wire.len(), SNPN_PNR_ANALYZER_WIRE_LEN);

        let decoded =
            SnpnDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage233_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_snpn_node(0x81);
    let rx_target = make_test_snpn_node(0x82);

    let mut engine = SnpnStateAnalyzerEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_snpn_lifecycle(
            PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY,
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
        12,  // Evaluated elements count
        16,  // Mean PNR fidelity
        20,  // Max resolvable photons
        24,  // Mean timing jitter
        28,  // Mean dynamic range
        32,  // Mean dark count rate
        36,  // Mean quantum efficiency
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = SnpnDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x44u8; 32];
    let res_wrong_key = SnpnDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(SnpnStateAnalyzerError::MacVerificationFailed)
    );
}

#[test]
fn test_stage233_edge_cases_and_monotonicity() {
    let auth_key = [0x42u8; 32];
    let tx_master = make_test_snpn_node(0x91);
    let rx_target = make_test_snpn_node(0x92);

    let mut engine = SnpnStateAnalyzerEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_snpn_lifecycle(
        PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(SnpnStateAnalyzerError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = SnpnStateAnalyzerEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_snpn_lifecycle(
        PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(
        err_col,
        Err(SnpnStateAnalyzerError::EndpointIdentityCollision)
    );

    // Empty calibration entries
    let mut engine_empty = SnpnStateAnalyzerEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_element_array_and_pnr_calibration(
        PROFILE_TIN_NBTI_N_MULTI_ELEMENT_PNR_ARRAY,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(
        err_empty,
        Err(SnpnStateAnalyzerError::EmptyCalibrationEntries)
    );
}
