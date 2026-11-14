#![forbid(unsafe_code)]
//! # Stage 184 Integration Tests: Fiber-Optic Distributed Acoustic Sensing (DAS) & Coherent Φ-OTDR Engine

use hyperii_hnx::distributed_acoustic_sensing::{
    make_test_das_node, DasCoherentOtdrDescriptor, DasFiberSegmentCalibrationEntry,
    DasStrainInterferometryTelemetryEntry, DistributedAcousticSensingEngine,
    DistributedAcousticSensingError, DISTRIBUTED_ACOUSTIC_SENSING_MAGIC,
    DISTRIBUTED_ACOUSTIC_SENSING_VERSION, DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN,
    FLAG_ALL_DAS_STAGES, MAX_DAS_LATENCY_NS, PROFILE_METROPOLITAN_DARK_FIBER_SEISMIC_TELEMETRY,
    PROFILE_QUANTUM_FREQUENCY_DISSEMINATION_PHASE_NOISE_CANCEL,
    PROFILE_SUBSEA_CABLE_ACOUSTIC_OCEANOGRAPHY_MESH,
    PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
};

fn generate_test_calibrations(count: usize) -> Vec<DasFiberSegmentCalibrationEntry> {
    (0..count)
        .map(|i| DasFiberSegmentCalibrationEntry {
            segment_index: i as u32,
            fiber_length_meters: 10_000 + ((i % 25) as u32) * 1_000,
            optical_pulse_width_ns: 80 + ((i % 15) as u32) * 10,
            repetition_rate_hz: 2_000 + ((i % 20) as u32) * 100,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<DasStrainInterferometryTelemetryEntry> {
    (0..count)
        .map(|i| DasStrainInterferometryTelemetryEntry {
            segment_index: i as u32,
            acoustic_strain_picostrain: 150 + ((i % 15) as u32) * 20,
            phase_noise_spectral_density_urad_rt_hz: 10 + ((i % 10) as u32) * 2,
            optical_snr_db: 35 + ((i % 12) as u32),
            fringe_contrast_permille: 900 + ((i % 10) as u32) * 5,
        })
        .collect()
}

#[test]
fn integration_stage184_distributed_acoustic_sensing_lifecycle() {
    let profiles = [
        PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
        PROFILE_METROPOLITAN_DARK_FIBER_SEISMIC_TELEMETRY,
        PROFILE_SUBSEA_CABLE_ACOUSTIC_OCEANOGRAPHY_MESH,
        PROFILE_QUANTUM_FREQUENCY_DISSEMINATION_PHASE_NOISE_CANCEL,
    ];

    let mut current_epoch = 100;
    let mut engine = DistributedAcousticSensingEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_das_node((0x10 + step_idx) as u8);
        let node_b = make_test_das_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_das_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN);
        assert_eq!(desc.magic, DISTRIBUTED_ACOUSTIC_SENSING_MAGIC);
        assert_eq!(desc.version, DISTRIBUTED_ACOUSTIC_SENSING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_DAS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_segment_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_DAS_LATENCY_NS);

        let decoded = DasCoherentOtdrDescriptor::from_wire_bytes(&wire)
            .unwrap_or_else(|e| panic!("Deserialization error: {e:?}"));
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage184_distributed_acoustic_sensing_16_point_tamper_matrix() {
    let node_a = make_test_das_node(0x42);
    let node_b = make_test_das_node(0x43);
    let mut engine = DistributedAcousticSensingEngine::new(0);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_das_lifecycle(
            PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
            &calibrations,
            &telemetry,
            1,
            &node_a,
            &node_b,
        )
        .expect("Full lifecycle execution failed");

    // Comprehensive 16-point offset matrix
    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = DasCoherentOtdrDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage184_distributed_acoustic_sensing_edge_cases_and_conformance() {
    let node_a = make_test_das_node(0xAA);
    let node_b = make_test_das_node(0xBB);
    let mut engine = DistributedAcousticSensingEngine::new(50);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // 1. Strict lifecycle step order enforcement
    let mut bad_order_engine = DistributedAcousticSensingEngine::new(50);
    let tele_res = bad_order_engine.step2_measure_strain_interferometry(&telemetry);
    assert!(matches!(
        tele_res,
        Err(DistributedAcousticSensingError::InvalidLifecycleOrder { .. })
    ));

    let latch_res = bad_order_engine.step3_latch_das_state(51, &node_a, &node_b);
    assert!(matches!(
        latch_res,
        Err(DistributedAcousticSensingError::InvalidLifecycleOrder { .. })
    ));

    // 2. Monotonic epoch progression enforcement
    engine
        .step1_calibrate_fiber_segments(
            PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
            &calibrations,
        )
        .expect("Calibration failed");
    engine
        .step2_measure_strain_interferometry(&telemetry)
        .expect("Telemetry measurement failed");

    let regressive_epoch_res = engine.step3_latch_das_state(50, &node_a, &node_b);
    assert!(matches!(
        regressive_epoch_res,
        Err(DistributedAcousticSensingError::NonMonotonicEpoch { .. })
    ));

    // 3. Endpoint collision rejection
    let collision_res = engine.step3_latch_das_state(51, &node_a, &node_a);
    assert!(matches!(
        collision_res,
        Err(DistributedAcousticSensingError::EndpointIdentityCollision)
    ));
}
