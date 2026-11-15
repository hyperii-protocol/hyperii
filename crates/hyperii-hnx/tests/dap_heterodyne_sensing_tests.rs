#![forbid(unsafe_code)]
//! # Stage 196 Integration Tests: Distributed Acoustic-Polarization Dual-Parameter Heterodyne Fiber Interferometric Sensing Mesh Engine

use hyperii_hnx::dap_heterodyne_sensing::{
    make_test_hdap_node, HdapDualParameterTelemetryEntry, HdapHeterodyneCalibrationEntry,
    HdapHeterodyneSensingDescriptor, HdapHeterodyneSensingEngine, HdapHeterodyneSensingError,
    FLAG_ALL_HDAP_STAGES, HDAP_HETERODYNE_SENSING_MAGIC, HDAP_HETERODYNE_SENSING_VERSION,
    HDAP_HETERODYNE_SENSING_WIRE_LEN, MAX_HDAP_LATENCY_NS,
    PROFILE_ACOUSTIC_POLARIZATION_SIMULTANEOUS_HETERODYNE_FAS,
    PROFILE_COHERENT_ORTHOGONAL_POLARIZATION_DIVERSITY_DAS,
    PROFILE_DISTRIBUTED_VIBRATION_DYNAMIC_BIREFRINGENCE_PROFILER,
    PROFILE_ULTRA_LONG_RANGE_BIDIRECTIONAL_POLARIMETRIC_MESH,
};

fn generate_test_calibrations(count: usize) -> Vec<HdapHeterodyneCalibrationEntry> {
    (0..count)
        .map(|i| HdapHeterodyneCalibrationEntry {
            zone_index: i as u32,
            sensing_range_meters: 5_000 + ((i % 20) as u32) * 1_000,
            heterodyne_beat_frequency_mhz: 50 + ((i % 15) as u32) * 10,
            polarization_extinction_permille: 920 + ((i % 25) as u32) * 3,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HdapDualParameterTelemetryEntry> {
    (0..count)
        .map(|i| HdapDualParameterTelemetryEntry {
            zone_index: i as u32,
            acoustic_strain_sensitivity_pn_strain: 10 + ((i % 30) as u32) * 2,
            sop_rotation_rate_mrad_s: 100 + ((i % 20) as u32) * 25,
            crosstalk_isolation_cb: 3_000 + ((i % 15) as u32) * 100,
        })
        .collect()
}

#[test]
fn integration_stage196_hdap_heterodyne_sensing_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_ACOUSTIC_POLARIZATION_SIMULTANEOUS_HETERODYNE_FAS,
        PROFILE_COHERENT_ORTHOGONAL_POLARIZATION_DIVERSITY_DAS,
        PROFILE_ULTRA_LONG_RANGE_BIDIRECTIONAL_POLARIMETRIC_MESH,
        PROFILE_DISTRIBUTED_VIBRATION_DYNAMIC_BIREFRINGENCE_PROFILER,
    ];

    let mut current_epoch = 100;
    let mut engine = HdapHeterodyneSensingEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hdap_node((0x10 + step_idx) as u8);
        let node_b = make_test_hdap_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hdap_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), HDAP_HETERODYNE_SENSING_WIRE_LEN);
        assert_eq!(desc.magic, HDAP_HETERODYNE_SENSING_MAGIC);
        assert_eq!(desc.version, HDAP_HETERODYNE_SENSING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HDAP_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_fiber_zone_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HDAP_LATENCY_NS);

        let decoded = HdapHeterodyneSensingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage196_hdap_heterodyne_sensing_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_hdap_node(0x33);
    let node_b = make_test_hdap_node(0x77);

    let mut engine = HdapHeterodyneSensingEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_hdap_lifecycle(
            PROFILE_ACOUSTIC_POLARIZATION_SIMULTANEOUS_HETERODYNE_FAS,
            &calibrations,
            &telemetry,
            60,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        1,   // magic[1]
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // evaluated_fiber_zone_count
        16,  // mean_sensing_range_meters
        20,  // mean_heterodyne_beat_frequency_mhz
        28,  // mean_acoustic_strain_sensitivity_pn_strain
        40,  // execution_latency_ns
        48,  // tx_master_hgei[0]
        80,  // rx_target_hgei[0]
        112, // heterodyne_calibration_merkle_root[0]
        144, // dual_parameter_telemetry_digest[0]
        208, // keyed_blake3_mac[0]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        let res = HdapHeterodyneSensingDescriptor::from_wire_bytes(&corrupted, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage196_hdap_heterodyne_sensing_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HdapHeterodyneSensingEngine::new(10).with_auth_key(auth_key);
    let node_a = make_test_hdap_node(0x42);
    let node_b = make_test_hdap_node(0x84);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Identical endpoint rejection
    let res = engine.execute_full_hdap_lifecycle(
        PROFILE_COHERENT_ORTHOGONAL_POLARIZATION_DIVERSITY_DAS,
        &calibrations,
        &telemetry,
        15,
        &node_a,
        &node_a,
    );
    assert!(matches!(
        res,
        Err(HdapHeterodyneSensingError::EndpointIdentityCollision)
    ));

    // Mismatched calibrations vs telemetry count
    let short_tele = generate_test_telemetry(4);
    let mut step_engine = HdapHeterodyneSensingEngine::new(20);
    step_engine
        .step1_calibrate_heterodyne(
            PROFILE_ULTRA_LONG_RANGE_BIDIRECTIONAL_POLARIMETRIC_MESH,
            &calibrations,
        )
        .unwrap();
    let res = step_engine.step2_measure_dual_parameters(&short_tele);
    assert!(matches!(
        res,
        Err(HdapHeterodyneSensingError::MismatchedEntryCount {
            cal_count: 8,
            tele_count: 4
        })
    ));

    // Non-monotonic epoch latching
    let mut mono_engine = HdapHeterodyneSensingEngine::new(50);
    mono_engine
        .step1_calibrate_heterodyne(
            PROFILE_DISTRIBUTED_VIBRATION_DYNAMIC_BIREFRINGENCE_PROFILER,
            &calibrations,
        )
        .unwrap();
    mono_engine
        .step2_measure_dual_parameters(&telemetry)
        .unwrap();
    let res = mono_engine.step3_latch_hdap_state(45, &node_a, &node_b);
    assert!(matches!(
        res,
        Err(HdapHeterodyneSensingError::NonMonotonicEpoch {
            last_epoch: 50,
            proposed: 45
        })
    ));
}
