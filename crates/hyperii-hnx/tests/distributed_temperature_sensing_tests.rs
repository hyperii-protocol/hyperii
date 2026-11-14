#![forbid(unsafe_code)]
//! # Stage 188 Integration Tests: Fiber-Optic Distributed Temperature Sensing (DTS) Engine

use hyperii_hnx::distributed_temperature_sensing::{
    make_test_dts_node, DistributedTemperatureSensingDescriptor,
    DistributedTemperatureSensingEngine, DistributedTemperatureSensingError,
    DtsFiberLoopCalibrationEntry, DtsRamanThermometryTelemetryEntry,
    DISTRIBUTED_TEMPERATURE_SENSING_MAGIC, DISTRIBUTED_TEMPERATURE_SENSING_VERSION,
    DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN, FLAG_ALL_DTS_STAGES, MAX_DTS_LATENCY_NS,
    PROFILE_CRYOGENIC_DILUTION_REFRIGERATOR_MULTICHANNEL_DTS,
    PROFILE_HIGH_TEMPERATURE_DOWNHOLE_HARSH_ENVIRONMENT_DTS,
    PROFILE_METROPOLITAN_LONG_HAUL_RAMAN_ANTI_STOKES_DTS,
    PROFILE_SUBSEA_QUANTUM_CABLE_THERMAL_PROFILING_MESH,
};

fn generate_test_calibrations(count: usize) -> Vec<DtsFiberLoopCalibrationEntry> {
    (0..count)
        .map(|i| DtsFiberLoopCalibrationEntry {
            segment_index: i as u32,
            fiber_length_meters: 200 + ((i % 50) as u32) * 20,
            spatial_resolution_mm: 800 + ((i % 20) as u32) * 50,
            raman_pump_wavelength_nm: 1064 + ((i % 10) as u32),
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<DtsRamanThermometryTelemetryEntry> {
    (0..count)
        .map(|i| DtsRamanThermometryTelemetryEntry {
            segment_index: i as u32,
            anti_stokes_ratio_permille: 450 + ((i % 30) as u32) * 5,
            temperature_reading_millikelvin: 298_000 + ((i % 50) as u32) * 100,
            temperature_uncertainty_millikelvin: 40 + ((i % 15) as u32) * 2,
        })
        .collect()
}

#[test]
fn integration_stage188_distributed_temperature_sensing_lifecycle() {
    let profiles = [
        PROFILE_METROPOLITAN_LONG_HAUL_RAMAN_ANTI_STOKES_DTS,
        PROFILE_SUBSEA_QUANTUM_CABLE_THERMAL_PROFILING_MESH,
        PROFILE_CRYOGENIC_DILUTION_REFRIGERATOR_MULTICHANNEL_DTS,
        PROFILE_HIGH_TEMPERATURE_DOWNHOLE_HARSH_ENVIRONMENT_DTS,
    ];

    let mut current_epoch = 100;
    let mut engine = DistributedTemperatureSensingEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_dts_node((0x10 + step_idx) as u8);
        let node_b = make_test_dts_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_dts_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN);
        assert_eq!(desc.magic, DISTRIBUTED_TEMPERATURE_SENSING_MAGIC);
        assert_eq!(desc.version, DISTRIBUTED_TEMPERATURE_SENSING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_DTS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_segment_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_DTS_LATENCY_NS);

        let decoded = DistributedTemperatureSensingDescriptor::from_wire_bytes(&wire)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage188_distributed_temperature_sensing_16_point_tamper_matrix() {
    let node_a = make_test_dts_node(0x33);
    let node_b = make_test_dts_node(0x77);

    let mut engine = DistributedTemperatureSensingEngine::new(50);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_dts_lifecycle(
            PROFILE_METROPOLITAN_LONG_HAUL_RAMAN_ANTI_STOKES_DTS,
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
        12,  // Segment count
        16,  // Fiber length
        20,  // Spatial resolution
        24,  // Pump wavelength
        28,  // Anti-Stokes ratio
        40,  // Latency
        48,  // Node A
        80,  // Node B
        208, // Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let res = DistributedTemperatureSensingDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte {offset} should have failed verification"
        );
    }
}

#[test]
fn integration_stage188_distributed_temperature_sensing_edge_cases_and_conformance() {
    let node_a = make_test_dts_node(0x44);
    let node_b = make_test_dts_node(0x88);

    let mut engine = DistributedTemperatureSensingEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Non-monotonic epoch check
    let res = engine.execute_full_dts_lifecycle(
        PROFILE_METROPOLITAN_LONG_HAUL_RAMAN_ANTI_STOKES_DTS,
        &calibrations,
        &telemetry,
        10, // Not > 10
        &node_a,
        &node_b,
    );
    assert!(matches!(
        res,
        Err(DistributedTemperatureSensingError::NonMonotonicEpoch { .. })
    ));

    // Collision check
    let res_coll = engine.execute_full_dts_lifecycle(
        PROFILE_METROPOLITAN_LONG_HAUL_RAMAN_ANTI_STOKES_DTS,
        &calibrations,
        &telemetry,
        20,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res_coll.unwrap_err(),
        DistributedTemperatureSensingError::EndpointIdentityCollision
    );
}
