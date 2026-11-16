#![forbid(unsafe_code)]
//! # Stage 201 Integration Tests: Continuous-Variable Quantum Key Distribution (CV-QKD) & Squeezed Vacuum Coherent State Transceiver Engine

use hyperii_crypto::cv_qkd_transceiver::{
    make_test_hcvq_node, HcvqChannelCalibrationEntry, HcvqQkdDescriptor, HcvqQkdEngine,
    HcvqQkdError, HcvqQuadratureTelemetryEntry, FLAG_ALL_HCVQ_STAGES, HCVQ_QKD_MAGIC,
    HCVQ_QKD_VERSION, HCVQ_QKD_WIRE_LEN, MAX_HCVQ_LATENCY_NS,
    PROFILE_FREE_SPACE_OPTICAL_DAYLIGHT_TURBULENCE_CV_QKD,
    PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
    PROFILE_PLUG_AND_PLAY_BIDIRECTIONAL_FIBER_CV_QKD,
    PROFILE_SQUEEZED_VACUUM_INJECTED_LONG_HAUL_CV_QKD,
};

fn generate_test_calibrations(count: usize) -> Vec<HcvqChannelCalibrationEntry> {
    (0..count)
        .map(|i| HcvqChannelCalibrationEntry {
            pulse_index: i as u32,
            modulation_variance_snu: 600 + ((i % 30) as u32) * 40,
            channel_transmittance_permille: 350 + ((i % 25) as u32) * 15,
            excess_noise_micro_snu: 1_200 + ((i % 20) as u32) * 180,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HcvqQuadratureTelemetryEntry> {
    (0..count)
        .map(|i| HcvqQuadratureTelemetryEntry {
            pulse_index: i as u32,
            homodyne_quantum_efficiency_permille: 780 + ((i % 20) as u32) * 9,
            reverse_reconciliation_efficiency_permille: 890 + ((i % 10) as u32) * 7,
            asymptotic_secret_key_rate_bps: 65_000 + ((i % 30) as u32) * 12_000,
        })
        .collect()
}

#[test]
fn integration_stage201_hcvq_qkd_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
        PROFILE_SQUEEZED_VACUUM_INJECTED_LONG_HAUL_CV_QKD,
        PROFILE_FREE_SPACE_OPTICAL_DAYLIGHT_TURBULENCE_CV_QKD,
        PROFILE_PLUG_AND_PLAY_BIDIRECTIONAL_FIBER_CV_QKD,
    ];

    let mut current_epoch = 100;
    let mut engine = HcvqQkdEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hcvq_node((0x10 + step_idx) as u8);
        let node_b = make_test_hcvq_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hcvq_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HCVQ full lifecycle execution must succeed");

        assert_eq!(wire.len(), HCVQ_QKD_WIRE_LEN);
        assert_eq!(&wire[0..4], &HCVQ_QKD_MAGIC);
        assert_eq!(wire[4], HCVQ_QKD_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HCVQ_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_symbol_pulse_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HCVQ_LATENCY_NS);

        let decoded = HcvqQkdDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage201_hcvq_qkd_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HcvqQkdEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hcvq_node(0x31);
    let node_b = make_test_hcvq_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hcvq_lifecycle(
            PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = HcvqQkdDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let key_tamper_res = HcvqQkdDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(matches!(
        key_tamper_res,
        Err(HcvqQkdError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage201_hcvq_qkd_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HcvqQkdEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(12);
    let telemetry = generate_test_telemetry(12);
    let node_a = make_test_hcvq_node(0x41);
    let node_b = make_test_hcvq_node(0x42);

    // Non-monotonic epoch rejection
    assert!(matches!(
        engine.execute_full_hcvq_lifecycle(
            PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            &calibrations,
            &telemetry,
            50,
            &node_a,
            &node_b,
        ),
        Err(HcvqQkdError::NonMonotonicEpoch { .. })
    ));

    // Endpoint identity collision
    assert!(matches!(
        engine.execute_full_hcvq_lifecycle(
            PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        ),
        Err(HcvqQkdError::EndpointIdentityCollision)
    ));

    // Invalid profile ID
    assert!(matches!(
        engine.execute_full_hcvq_lifecycle(0, &calibrations, &telemetry, 52, &node_a, &node_b,),
        Err(HcvqQkdError::InvalidProfileId { .. })
    ));

    // Empty calibrations
    assert!(matches!(
        engine.execute_full_hcvq_lifecycle(
            PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            &[],
            &telemetry,
            53,
            &node_a,
            &node_b,
        ),
        Err(HcvqQkdError::EmptyCalibrationEntries)
    ));

    // Empty telemetry
    assert!(matches!(
        engine.execute_full_hcvq_lifecycle(
            PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            &calibrations,
            &[],
            54,
            &node_a,
            &node_b,
        ),
        Err(HcvqQkdError::EmptyTelemetryEntries)
    ));
}
