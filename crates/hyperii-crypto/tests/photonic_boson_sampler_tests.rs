#![forbid(unsafe_code)]
//! # Stage 205 Integration Tests: Integrated Photonic Quantum Random Walk & Multi-Mode Boson Sampling Verifier

use hyperii_crypto::photonic_boson_sampler::{
    make_test_hbos_node, HbosBosonSamplingDescriptor, HbosBosonSamplingEngine,
    HbosBosonSamplingError, HbosInterferometerCalibrationEntry, HbosSamplingTelemetryEntry,
    FLAG_ALL_HBOS_STAGES, HBOS_BOSON_SAMPLING_MAGIC, HBOS_BOSON_SAMPLING_VERSION,
    HBOS_BOSON_SAMPLING_WIRE_LEN, MAX_HBOS_LATENCY_NS,
    PROFILE_DISCRETE_TIME_QUANTUM_WALK_GRAPH_ISOMORPHISM,
    PROFILE_GAUSSIAN_BOSON_SAMPLER_MOLECULAR_SPECTRA, PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER,
    PROFILE_TIME_BIN_MULTIPLEXED_LOOP_SAMPLING_VERIFIER,
};

fn generate_test_calibrations(count: usize) -> Vec<HbosInterferometerCalibrationEntry> {
    (0..count)
        .map(|i| HbosInterferometerCalibrationEntry {
            stage_index: i as u32,
            phase_shifter_bias_millirad: 1_200 + ((i % 30) as u32) * 5,
            beam_splitter_coupling_permille: 490 + ((i % 20) as u32),
            insertion_loss_millidb: 40 + ((i % 15) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HbosSamplingTelemetryEntry> {
    (0..count)
        .map(|i| HbosSamplingTelemetryEntry {
            shot_index: i as u32,
            output_coincidence_pattern_mask: 0x0000_1000 + (i as u32) * 4,
            photon_bunching_g2_scaled: 10 + ((i % 10) as u32),
            sampling_latency_nanoseconds: 120 + ((i % 25) as u32) * 2,
        })
        .collect()
}

#[test]
fn integration_stage205_hbos_boson_sampling_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER,
        PROFILE_GAUSSIAN_BOSON_SAMPLER_MOLECULAR_SPECTRA,
        PROFILE_DISCRETE_TIME_QUANTUM_WALK_GRAPH_ISOMORPHISM,
        PROFILE_TIME_BIN_MULTIPLEXED_LOOP_SAMPLING_VERIFIER,
    ];

    let mut current_epoch = 100;
    let mut engine = HbosBosonSamplingEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hbos_node((0x10 + step_idx) as u8);
        let node_b = make_test_hbos_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hbos_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HBOS full lifecycle execution must succeed");

        assert_eq!(wire.len(), HBOS_BOSON_SAMPLING_WIRE_LEN);
        assert_eq!(&wire[0..4], &HBOS_BOSON_SAMPLING_MAGIC);
        assert_eq!(wire[4], HBOS_BOSON_SAMPLING_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HBOS_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_sampling_shot_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HBOS_LATENCY_NS);

        let decoded = HbosBosonSamplingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage205_hbos_boson_sampling_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HbosBosonSamplingEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hbos_node(0x31);
    let node_b = make_test_hbos_node(0x32);

    let (_desc, wire) = engine
        .execute_full_hbos_lifecycle(
            PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER,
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

        let res = HbosBosonSamplingDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = HbosBosonSamplingDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage205_hbos_boson_sampling_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HbosBosonSamplingEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_hbos_node(0x44);
    let node_b = make_test_hbos_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_hbos_lifecycle(
            PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        HbosBosonSamplingError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = HbosBosonSamplingEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_hbos_lifecycle(
            PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        HbosBosonSamplingError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
