#![forbid(unsafe_code)]
//! # Stage 237: Cryogenic Multi-Channel Superconducting Nanowire Qubit Coherence & Dephasing Tomography Engine Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/468, Stage 237
//! - CONF-219 Attestation Gate

use hyperii_crypto::nanowire_coherence_dephasing_tomography::{
    make_test_sndt_node, SndtChannelCalibrationEntry, SndtCoherenceTelemetryEntry, SndtDescriptor,
    SndtTomographyEngine, SndtTomographyError, FLAG_ALL_SNDT_STAGES, MAX_SNDT_LATENCY_NS,
    PROFILE_FLUXONIUM_LONG_COHERENCE_NANOWIRE_TOMOGRAPHY,
    PROFILE_SPIN_QUBIT_NANOWIRE_CHARGE_NOISE_CHARACTERIZATION,
    PROFILE_SUB_KELVIN_HIGH_PURITY_CLUSTER_DEPHASING_ANALYSIS,
    PROFILE_TRANSMON_SUPERCONDUCTING_NANOWIRE_DISPERSIVE_DEPHASING, SNDT_COHERENCE_ENGINE_MAGIC,
    SNDT_COHERENCE_ENGINE_VERSION, SNDT_COHERENCE_ENGINE_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<SndtChannelCalibrationEntry> {
    (0..count)
        .map(|i| SndtChannelCalibrationEntry {
            channel_id: i as u32 + 1,
            qubit_resonance_frequency_mhz: 5000 + ((i % 16) as u32) * 100,
            cavity_dispersive_shift_khz: 1200 + ((i % 8) as u32) * 50,
            readout_pulse_duration_ns: 100 + ((i % 12) as u32) * 5,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SndtCoherenceTelemetryEntry> {
    (0..count)
        .map(|i| SndtCoherenceTelemetryEntry {
            channel_id: i as u32 + 1,
            t1_relaxation_us: 150 + ((i % 10) as u32) * 10,
            t2_dephasing_us: 200 + ((i % 8) as u32) * 15,
            readout_fidelity_permille: 990 + ((i % 6) as u32),
        })
        .collect()
}

#[test]
fn test_stage237_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_TRANSMON_SUPERCONDUCTING_NANOWIRE_DISPERSIVE_DEPHASING,
        PROFILE_FLUXONIUM_LONG_COHERENCE_NANOWIRE_TOMOGRAPHY,
        PROFILE_SPIN_QUBIT_NANOWIRE_CHARGE_NOISE_CHARACTERIZATION,
        PROFILE_SUB_KELVIN_HIGH_PURITY_CLUSTER_DEPHASING_ANALYSIS,
    ];

    let auth_key = [0x7Bu8; 32];
    let tx_master = make_test_sndt_node(0x51);
    let rx_target = make_test_sndt_node(0x52);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SndtTomographyEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_sndt_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, SNDT_COHERENCE_ENGINE_MAGIC);
        assert_eq!(desc.version, SNDT_COHERENCE_ENGINE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNDT_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_channels_count, 8);
        assert!(desc.mean_t1_relaxation_us >= 1);
        assert!(desc.mean_t2_dephasing_us >= 1);
        assert!(desc.mean_coherence_fidelity_permille >= 800);
        assert!(desc.mean_state_purity_permille >= 750);
        assert!(desc.mean_readout_fidelity_permille >= 900);
        assert!(desc.mean_quantum_efficiency_permille >= 900);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_SNDT_LATENCY_NS);

        assert_eq!(wire.len(), SNDT_COHERENCE_ENGINE_WIRE_LEN);

        let decoded =
            SndtDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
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
fn test_stage237_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = make_test_sndt_node(0x85);
    let rx_target = make_test_sndt_node(0x86);

    let mut engine = SndtTomographyEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(16);
    let telemetry = sample_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_sndt_lifecycle(
            PROFILE_TRANSMON_SUPERCONDUCTING_NANOWIRE_DISPERSIVE_DEPHASING,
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
        16,  // Mean T1 relaxation
        20,  // Mean T2 dephasing
        24,  // Mean coherence fidelity
        28,  // Mean state purity
        32,  // Mean readout fidelity
        36,  // Mean quantum efficiency
        40,  // Latency ns
        48,  // Tx master HGEI
        80,  // Rx target HGEI
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = SndtDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must fail validation",
            offset
        );
    }

    // Wrong auth key must fail MAC validation
    let wrong_key = [0x44u8; 32];
    let res_wrong_key = SndtDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert_eq!(
        res_wrong_key,
        Err(SndtTomographyError::MacVerificationFailed)
    );
}

#[test]
fn test_stage237_edge_cases_and_monotonicity() {
    let auth_key = [0x42u8; 32];
    let tx_master = make_test_sndt_node(0x95);
    let rx_target = make_test_sndt_node(0x96);

    let mut engine = SndtTomographyEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch regression (10 <= 10)
    let err_regress = engine.execute_full_sndt_lifecycle(
        PROFILE_TRANSMON_SUPERCONDUCTING_NANOWIRE_DISPERSIVE_DEPHASING,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        err_regress,
        Err(SndtTomographyError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Endpoint identity collision
    let mut engine_col = SndtTomographyEngine::new(0).with_auth_key(auth_key);
    let err_col = engine_col.execute_full_sndt_lifecycle(
        PROFILE_TRANSMON_SUPERCONDUCTING_NANOWIRE_DISPERSIVE_DEPHASING,
        &calibration,
        &telemetry,
        1,
        &tx_master,
        &tx_master, // Collision
    );
    assert_eq!(err_col, Err(SndtTomographyError::EndpointIdentityCollision));

    // Empty calibration entries
    let mut engine_empty = SndtTomographyEngine::new(0).with_auth_key(auth_key);
    let err_empty = engine_empty.initialize_channel_array_and_calibration(
        PROFILE_TRANSMON_SUPERCONDUCTING_NANOWIRE_DISPERSIVE_DEPHASING,
        &[],
        &tx_master,
        &rx_target,
    );
    assert_eq!(err_empty, Err(SndtTomographyError::EmptyCalibrationEntries));
}
