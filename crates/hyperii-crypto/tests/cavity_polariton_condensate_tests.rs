#![forbid(unsafe_code)]
//! # Stage 193 Integration Tests: Cavity Polariton Condensate Room-Temperature Quantum Optical Bistability & Non-Equilibrium Soliton Router Engine

use hyperii_crypto::cavity_polariton_condensate::{
    make_test_hcpr_node, HcprCavityPumpingCalibrationEntry, HcprPolaritonCondensateDescriptor,
    HcprPolaritonCondensateEngine, HcprPolaritonCondensateError, HcprSolitonRoutingTelemetryEntry,
    FLAG_ALL_HCPR_STAGES, HCPR_POLARITON_CONDENSATE_MAGIC, HCPR_POLARITON_CONDENSATE_VERSION,
    HCPR_POLARITON_CONDENSATE_WIRE_LEN, MAX_HCPR_LATENCY_NS,
    PROFILE_ORGANIC_MICROCAVITY_ULTRAFAST_OPTICAL_BISTABILITY,
    PROFILE_PEROVSKITE_MICROCAVITY_ROOM_TEMP_POLARITON,
    PROFILE_TMD_MONOLAYER_COUPLED_CHIRAL_SOLITON_ROUTER,
    PROFILE_ZNO_WIDE_BANDGAP_EXCITON_POLARITON_CONDENSATE,
};

fn generate_test_calibrations(count: usize) -> Vec<HcprCavityPumpingCalibrationEntry> {
    (0..count)
        .map(|i| HcprCavityPumpingCalibrationEntry {
            channel_index: i as u32,
            rabi_splitting_energy_mev: 50 + ((i % 20) as u32) * 10,
            condensation_threshold_u_w: 500 + ((i % 15) as u32) * 100,
            bistability_hysteresis_width_permille: 200 + ((i % 25) as u32) * 15,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HcprSolitonRoutingTelemetryEntry> {
    (0..count)
        .map(|i| HcprSolitonRoutingTelemetryEntry {
            channel_index: i as u32,
            soliton_propagation_velocity_km_s: 1_000 + ((i % 30) as u32) * 200,
            switching_energy_attojoules: 5 + ((i % 20) as u32) * 2,
            extinction_ratio_permille: 850 + ((i % 10) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage193_hcpr_polariton_condensate_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_PEROVSKITE_MICROCAVITY_ROOM_TEMP_POLARITON,
        PROFILE_ZNO_WIDE_BANDGAP_EXCITON_POLARITON_CONDENSATE,
        PROFILE_TMD_MONOLAYER_COUPLED_CHIRAL_SOLITON_ROUTER,
        PROFILE_ORGANIC_MICROCAVITY_ULTRAFAST_OPTICAL_BISTABILITY,
    ];

    let mut current_epoch = 100;
    let mut engine = HcprPolaritonCondensateEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hcpr_node((0x10 + step_idx) as u8);
        let node_b = make_test_hcpr_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hcpr_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), HCPR_POLARITON_CONDENSATE_WIRE_LEN);
        assert_eq!(desc.magic, HCPR_POLARITON_CONDENSATE_MAGIC);
        assert_eq!(desc.version, HCPR_POLARITON_CONDENSATE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HCPR_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_channel_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HCPR_LATENCY_NS);

        let decoded = HcprPolaritonCondensateDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage193_hcpr_polariton_condensate_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_hcpr_node(0x33);
    let node_b = make_test_hcpr_node(0x77);

    let mut engine = HcprPolaritonCondensateEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_hcpr_lifecycle(
            PROFILE_PEROVSKITE_MICROCAVITY_ROOM_TEMP_POLARITON,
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
        12,  // evaluated_channel_count
        16,  // mean_rabi_splitting_energy_mev
        20,  // mean_condensation_threshold_u_w
        28,  // mean_soliton_propagation_velocity_km_s
        40,  // execution_latency_ns
        48,  // tx_master_hgei[0]
        80,  // rx_target_hgei[0]
        112, // cavity_calibration_merkle_root[0]
        144, // soliton_routing_digest[0]
        208, // keyed_blake3_mac[0]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        let res = HcprPolaritonCondensateDescriptor::from_wire_bytes(&corrupted, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage193_hcpr_polariton_condensate_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HcprPolaritonCondensateEngine::new(10).with_auth_key(auth_key);
    let node_a = make_test_hcpr_node(0x42);
    let node_b = make_test_hcpr_node(0x84);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Identical endpoint rejection
    let res = engine.execute_full_hcpr_lifecycle(
        PROFILE_ZNO_WIDE_BANDGAP_EXCITON_POLARITON_CONDENSATE,
        &calibrations,
        &telemetry,
        15,
        &node_a,
        &node_a,
    );
    assert!(matches!(
        res,
        Err(HcprPolaritonCondensateError::EndpointIdentityCollision)
    ));

    // Mismatched calibrations vs telemetry count
    let short_tele = generate_test_telemetry(4);
    let mut step_engine = HcprPolaritonCondensateEngine::new(20);
    step_engine
        .step1_calibrate_cavity_pumping(
            PROFILE_TMD_MONOLAYER_COUPLED_CHIRAL_SOLITON_ROUTER,
            &calibrations,
        )
        .unwrap();
    let res = step_engine.step2_measure_soliton_routing(&short_tele);
    assert!(matches!(
        res,
        Err(HcprPolaritonCondensateError::MismatchedEntryCount {
            cal_count: 8,
            tele_count: 4
        })
    ));

    // Non-monotonic epoch latching
    let mut mono_engine = HcprPolaritonCondensateEngine::new(50);
    mono_engine
        .step1_calibrate_cavity_pumping(
            PROFILE_ORGANIC_MICROCAVITY_ULTRAFAST_OPTICAL_BISTABILITY,
            &calibrations,
        )
        .unwrap();
    mono_engine
        .step2_measure_soliton_routing(&telemetry)
        .unwrap();
    let res = mono_engine.step3_latch_hcpr_state(45, &node_a, &node_b);
    assert!(matches!(
        res,
        Err(HcprPolaritonCondensateError::NonMonotonicEpoch {
            last_epoch: 50,
            proposed: 45
        })
    ));
}
