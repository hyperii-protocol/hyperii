#![forbid(unsafe_code)]
//! # Stage 173 Integration Tests: Cryogenic Superconducting Rapid Single-Flux-Quantum (RSFQ) Logic & Ultra-Low-Power Digital Quantum Coprocessor Mesh Engine
//!
//! Master Specification Chapter 3, 157, Table 13.8 (`CONF-155`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).

use hyperii_crypto::rsfq_coprocessor::{
    make_test_rsfq_node, RsfqCoprocessorDescriptor, RsfqCoprocessorEngine, RsfqCoprocessorError,
    RsfqGateCalibrationEntry, RsfqSwitchingTelemetryEntry, FLAG_ALL_RSFQ_STAGES,
    MAX_RSFQ_LATENCY_NS, PROFILE_ENERGY_EFFICIENT_SFQ_ERSFQ_LATTICE,
    PROFILE_HIGH_TC_YBCO_HIGH_TEMPERATURE_SFQ, PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ,
    PROFILE_RECIPROCAL_QUANTUM_LOGIC_RQL_PIPELINE, RSFQ_COPROCESSOR_MAGIC,
    RSFQ_COPROCESSOR_VERSION, RSFQ_COPROCESSOR_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<RsfqGateCalibrationEntry> {
    (0..count)
        .map(|i| RsfqGateCalibrationEntry {
            gate_index: i as u32,
            critical_current_ua: 150 + ((i % 10) as u32) * 10,
            normal_resistance_mohm: 1200 + ((i % 10) as u32) * 50,
            bias_margin_percent: 25 + ((i % 5) as u32),
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<RsfqSwitchingTelemetryEntry> {
    (0..count)
        .map(|i| RsfqSwitchingTelemetryEntry {
            gate_index: i as u32,
            clock_frequency_mhz: 20_000 + ((i % 10) as u32) * 1_000,
            switching_energy_zj: 120 + ((i % 10) as u32) * 10,
            bit_error_rate_log10: 12 + ((i % 4) as u32),
            coherence_preservation_permille: 980 + ((i % 15) as u32),
        })
        .collect()
}

#[test]
fn integration_stage173_rsfq_lifecycle() {
    let profiles = [
        PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ,
        PROFILE_ENERGY_EFFICIENT_SFQ_ERSFQ_LATTICE,
        PROFILE_RECIPROCAL_QUANTUM_LOGIC_RQL_PIPELINE,
        PROFILE_HIGH_TC_YBCO_HIGH_TEMPERATURE_SFQ,
    ];

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = RsfqCoprocessorEngine::new((idx as u32) * 10);
        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);
        let tx = make_test_rsfq_node(0x10 + idx as u8);
        let rx = make_test_rsfq_node(0x50 + idx as u8);

        let target_epoch = (idx as u32) * 10 + 1;
        let (desc, wire) = engine
            .execute_full_rsfq_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                4_200,
                target_epoch,
                &tx,
                &rx,
            )
            .expect("Stage 173 RSFQ lifecycle must succeed");

        assert_eq!(desc.magic, RSFQ_COPROCESSOR_MAGIC);
        assert_eq!(desc.version, RSFQ_COPROCESSOR_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_RSFQ_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, target_epoch);
        assert_eq!(desc.gate_count, 32);
        assert_eq!(desc.operating_temp_mk, 4_200);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert!(desc.execution_latency_ns <= MAX_RSFQ_LATENCY_NS);

        assert_eq!(wire.len(), RSFQ_COPROCESSOR_WIRE_LEN);
        let parsed = RsfqCoprocessorDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, parsed);
    }
}

#[test]
fn integration_stage173_rsfq_16_point_tamper_matrix() {
    let mut engine = RsfqCoprocessorEngine::new(0);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let tx = make_test_rsfq_node(0xAA);
    let rx = make_test_rsfq_node(0xBB);

    let (_desc, canonical_wire) = engine
        .execute_full_rsfq_lifecycle(
            PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ,
            &calibrations,
            &telemetry,
            4_200,
            1,
            &tx,
            &rx,
        )
        .expect("Lifecycle execution failed");

    let tamper_offsets: [usize; 16] = [
        0,   // Point 1: Magic byte 0
        3,   // Point 2: Magic byte 3
        4,   // Point 3: Protocol version
        5,   // Point 4: Flags
        6,   // Point 5: Profile ID
        8,   // Point 6: Epoch
        12,  // Point 7: Gate count
        16,  // Point 8: Clock frequency
        20,  // Point 9: Bias margin
        24,  // Point 10: Switching energy
        28,  // Point 11: Bit-error rate
        32,  // Point 12: Operating temp
        36,  // Point 13: Coherence preservation
        48,  // Point 14: TX master HGEI
        80,  // Point 15: RX target HGEI
        224, // Point 16: Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0x7F;
        let res = RsfqCoprocessorDescriptor::from_wire_bytes(&corrupted);
        assert!(
            res.is_err(),
            "Corruption at offset {offset} must fail integrity verification"
        );
    }
}

#[test]
fn integration_stage173_rsfq_edge_cases_and_conformance() {
    let mut engine = RsfqCoprocessorEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);
    let tx = make_test_rsfq_node(0x01);
    let rx = make_test_rsfq_node(0x02);

    // 1. Unknown profile rejection
    assert!(matches!(
        engine.step1_calibrate_rsfq_gates(0, &calibrations),
        Err(RsfqCoprocessorError::UnknownProfile(0))
    ));
    assert!(matches!(
        engine.step1_calibrate_rsfq_gates(5, &calibrations),
        Err(RsfqCoprocessorError::UnknownProfile(5))
    ));

    // 2. Out of sequence rejection
    assert!(matches!(
        engine.step2_measure_switching_dynamics(&telemetry, 4_200),
        Err(RsfqCoprocessorError::StepOutOfSequence {
            expected_step: 1,
            actual_step: 0
        })
    ));

    // Execute Step 1
    engine
        .step1_calibrate_rsfq_gates(PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ, &calibrations)
        .expect("Step 1 must succeed");

    // 3. Step 3 before Step 2 rejection
    assert!(matches!(
        engine.step3_latch_coprocessor_state(11, &tx, &rx),
        Err(RsfqCoprocessorError::StepOutOfSequence {
            expected_step: 2,
            actual_step: 1
        })
    ));

    // 4. Invalid operating temperature in Step 2
    assert!(matches!(
        engine.step2_measure_switching_dynamics(&telemetry, 100_000),
        Err(RsfqCoprocessorError::InvalidOperatingTemperature { .. })
    ));

    // Execute Step 2
    engine
        .step2_measure_switching_dynamics(&telemetry, 4_200)
        .expect("Step 2 must succeed");

    // 5. Non-monotonic epoch progression rejection
    assert!(matches!(
        engine.step3_latch_coprocessor_state(10, &tx, &rx),
        Err(RsfqCoprocessorError::NonMonotonicEpoch {
            previous: 10,
            current: 10
        })
    ));
    assert!(matches!(
        engine.step3_latch_coprocessor_state(9, &tx, &rx),
        Err(RsfqCoprocessorError::NonMonotonicEpoch {
            previous: 10,
            current: 9
        })
    ));

    // 6. Identical endpoints rejection
    assert!(matches!(
        engine.step3_latch_coprocessor_state(11, &tx, &tx),
        Err(RsfqCoprocessorError::IdenticalEndpoints)
    ));

    // Successful completion
    let (desc, wire) = engine
        .step3_latch_coprocessor_state(11, &tx, &rx)
        .expect("Step 3 must succeed");
    assert_eq!(desc.epoch, 11);
    assert_eq!(wire.len(), RSFQ_COPROCESSOR_WIRE_LEN);
}
