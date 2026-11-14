#![forbid(unsafe_code)]
//! # Stage 187 Integration Tests: Solid-State Single-Photon Source (SPS) Engine

use hyperii_crypto::single_photon_source::{
    make_test_sps_node, SinglePhotonSourceDescriptor, SinglePhotonSourceEngine,
    SinglePhotonSourceError, SpsMicrocavityCalibrationEntry, SpsQuantumOpticsTelemetryEntry,
    FLAG_ALL_SPS_STAGES, MAX_SPS_LATENCY_NS, PROFILE_CIRCULAR_BRAGG_GRATING_BULLSEYE_PURCELL_SPS,
    PROFILE_INGAAS_MICROPILLED_CAVITY_DETERMINISTIC_SPS,
    PROFILE_POLARIZATION_ENTANGLED_BIEXCITON_PHOTON_PAIR,
    PROFILE_RESONANCE_FLUORESCENCE_FIBER_PIGTAILED_PLUG_PLAY, SINGLE_PHOTON_SOURCE_MAGIC,
    SINGLE_PHOTON_SOURCE_VERSION, SINGLE_PHOTON_SOURCE_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<SpsMicrocavityCalibrationEntry> {
    (0..count)
        .map(|i| SpsMicrocavityCalibrationEntry {
            emitter_index: i as u32,
            purcell_factor_fp: 18 + ((i % 15) as u32),
            cavity_quality_factor_q: 12_000 + ((i % 12) as u32) * 600,
            pulse_repetition_rate_mhz: 75 + ((i % 8) as u32) * 5,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SpsQuantumOpticsTelemetryEntry> {
    (0..count)
        .map(|i| SpsQuantumOpticsTelemetryEntry {
            emitter_index: i as u32,
            second_order_correlation_g2_permille: 12 + ((i % 10) as u32),
            hom_indistinguishability_permille: 960 + ((i % 8) as u32) * 4,
            first_lens_brightness_permille: 450 + ((i % 10) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage187_single_photon_source_lifecycle() {
    let profiles = [
        PROFILE_INGAAS_MICROPILLED_CAVITY_DETERMINISTIC_SPS,
        PROFILE_CIRCULAR_BRAGG_GRATING_BULLSEYE_PURCELL_SPS,
        PROFILE_POLARIZATION_ENTANGLED_BIEXCITON_PHOTON_PAIR,
        PROFILE_RESONANCE_FLUORESCENCE_FIBER_PIGTAILED_PLUG_PLAY,
    ];

    let mut current_epoch = 100;
    let mut engine = SinglePhotonSourceEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_sps_node((0x10 + step_idx) as u8);
        let node_b = make_test_sps_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_sps_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), SINGLE_PHOTON_SOURCE_WIRE_LEN);
        assert_eq!(desc.magic, SINGLE_PHOTON_SOURCE_MAGIC);
        assert_eq!(desc.version, SINGLE_PHOTON_SOURCE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SPS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_emitter_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_SPS_LATENCY_NS);

        let decoded =
            SinglePhotonSourceDescriptor::from_wire_bytes(&wire).expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage187_single_photon_source_16_point_tamper_matrix() {
    let node_a = make_test_sps_node(0x33);
    let node_b = make_test_sps_node(0x77);

    let mut engine = SinglePhotonSourceEngine::new(50);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_sps_lifecycle(
            PROFILE_INGAAS_MICROPILLED_CAVITY_DETERMINISTIC_SPS,
            &calibrations,
            &telemetry,
            60,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution failed");

    // 16 tamper points across distinct semantic regions
    let tamper_offsets = [
        0, 1, 3,   // Magic
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Emitter count
        16,  // Purcell factor
        20,  // Cavity Q
        24,  // Pulse rep rate
        28,  // g2 permille
        40,  // Latency
        48,  // Node A
        80,  // Node B
        208, // Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let res = SinglePhotonSourceDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte {offset} should have failed verification"
        );
    }
}

#[test]
fn integration_stage187_single_photon_source_edge_cases_and_conformance() {
    let node_a = make_test_sps_node(0x44);
    let node_b = make_test_sps_node(0x88);

    let mut engine = SinglePhotonSourceEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Non-monotonic epoch check
    let res = engine.execute_full_sps_lifecycle(
        PROFILE_INGAAS_MICROPILLED_CAVITY_DETERMINISTIC_SPS,
        &calibrations,
        &telemetry,
        10, // Not > 10
        &node_a,
        &node_b,
    );
    assert!(matches!(
        res,
        Err(SinglePhotonSourceError::NonMonotonicEpoch { .. })
    ));

    // Collision check
    let res_coll = engine.execute_full_sps_lifecycle(
        PROFILE_INGAAS_MICROPILLED_CAVITY_DETERMINISTIC_SPS,
        &calibrations,
        &telemetry,
        20,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res_coll.unwrap_err(),
        SinglePhotonSourceError::EndpointIdentityCollision
    );
}
