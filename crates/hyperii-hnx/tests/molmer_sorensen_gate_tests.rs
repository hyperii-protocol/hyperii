#![forbid(unsafe_code)]
//! # Stage 174 Integration Tests: Trapped-Ion Surface-Electrode Paul Trap & Coherent Phonon-Mediated Mølmer-Sørensen Entanglement Gate Mesh Engine
//!
//! Master Specification Chapter 3, 158, Table 13.9 (`CONF-156`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-403`).

use hyperii_hnx::molmer_sorensen_gate::{
    make_test_molmer_sorensen_node, MolmerSorensenError, MolmerSorensenGateDescriptor,
    MolmerSorensenGateEngine, MolmerSorensenGateTelemetryEntry,
    MolmerSorensenQubitCalibrationEntry, FLAG_ALL_MS_STAGES, MAX_MS_LATENCY_NS,
    MOLMER_SORENSEN_GATE_MAGIC, MOLMER_SORENSEN_GATE_VERSION, MOLMER_SORENSEN_GATE_WIRE_LEN,
    PROFILE_BARIUM_133_OPTICAL_CLOCK_METROLOGY_TRAP,
    PROFILE_BERYLLIUM_9_FAST_TRANSPORT_SHUTTLING_MESH,
    PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP, PROFILE_YTTERBIUM_171_HYPERFINE_CRYOGENIC_TRAP,
};

fn generate_test_calibrations(count: usize) -> Vec<MolmerSorensenQubitCalibrationEntry> {
    (0..count)
        .map(|i| MolmerSorensenQubitCalibrationEntry {
            qubit_pair_index: i as u32,
            secular_frequency_khz: 2_500 + ((i % 15) as u32) * 100,
            lamb_dicke_parameter_permille: 80 + ((i % 10) as u32) * 4,
            carrier_rabi_frequency_khz: 200 + ((i % 10) as u32) * 10,
            sideband_detuning_khz: 25 + ((i % 5) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<MolmerSorensenGateTelemetryEntry> {
    (0..count)
        .map(|i| MolmerSorensenGateTelemetryEntry {
            qubit_pair_index: i as u32,
            gate_duration_us: 40 + ((i % 10) as u32) * 2,
            motional_heating_rate_quanta_s: 10 + ((i % 15) as u32) * 3,
            trap_temperature_mk: 4_200,
            entanglement_fidelity_permille: 980 + ((i % 15) as u32),
        })
        .collect()
}

#[test]
fn integration_stage174_molmer_sorensen_lifecycle() {
    let profiles = [
        PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP,
        PROFILE_YTTERBIUM_171_HYPERFINE_CRYOGENIC_TRAP,
        PROFILE_BERYLLIUM_9_FAST_TRANSPORT_SHUTTLING_MESH,
        PROFILE_BARIUM_133_OPTICAL_CLOCK_METROLOGY_TRAP,
    ];

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = MolmerSorensenGateEngine::new((idx as u32) * 10);
        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);
        let tx = make_test_molmer_sorensen_node(0x10 + idx as u8);
        let rx = make_test_molmer_sorensen_node(0x60 + idx as u8);

        let target_epoch = (idx as u32) * 10 + 1;
        let (desc, wire) = engine
            .execute_full_ms_lifecycle(profile, &calibrations, &telemetry, target_epoch, &tx, &rx)
            .expect("Stage 174 Mølmer-Sørensen lifecycle must succeed");

        assert_eq!(desc.magic, MOLMER_SORENSEN_GATE_MAGIC);
        assert_eq!(desc.version, MOLMER_SORENSEN_GATE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_MS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, target_epoch);
        assert_eq!(desc.qubit_pair_count, 32);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert!(desc.execution_latency_ns <= MAX_MS_LATENCY_NS);

        assert_eq!(wire.len(), MOLMER_SORENSEN_GATE_WIRE_LEN);
        let parsed = MolmerSorensenGateDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, parsed);
    }
}

#[test]
fn integration_stage174_molmer_sorensen_16_point_tamper_matrix() {
    let mut engine = MolmerSorensenGateEngine::new(0);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let tx = make_test_molmer_sorensen_node(0xAA);
    let rx = make_test_molmer_sorensen_node(0xBB);

    let (_desc, canonical_wire) = engine
        .execute_full_ms_lifecycle(
            PROFILE_YTTERBIUM_171_HYPERFINE_CRYOGENIC_TRAP,
            &calibrations,
            &telemetry,
            1,
            &tx,
            &rx,
        )
        .expect("Lifecycle execution failed");

    let tamper_offsets: [usize; 16] = [
        0,   // Point 1: Magic byte 0
        1,   // Point 2: Magic byte 1
        4,   // Point 3: Protocol version
        5,   // Point 4: Flags
        6,   // Point 5: Profile ID
        8,   // Point 6: Epoch
        12,  // Point 7: Qubit pair count
        16,  // Point 8: Secular frequency
        20,  // Point 9: Lamb-Dicke parameter
        24,  // Point 10: Gate duration
        28,  // Point 11: Motional heating rate
        32,  // Point 12: Trap temperature
        36,  // Point 13: Entanglement fidelity
        48,  // Point 14: TX master HGEI
        80,  // Point 15: RX target HGEI
        224, // Point 16: Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0x7E;
        let res = MolmerSorensenGateDescriptor::from_wire_bytes(&corrupted);
        assert!(
            res.is_err(),
            "Corruption at offset {offset} must fail integrity verification"
        );
    }
}

#[test]
fn integration_stage174_molmer_sorensen_edge_cases_and_conformance() {
    let mut engine = MolmerSorensenGateEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);
    let tx = make_test_molmer_sorensen_node(0x01);
    let rx = make_test_molmer_sorensen_node(0x02);

    // 1. Unknown profile rejection
    assert!(matches!(
        engine.step1_calibrate_motional_modes(0, &calibrations),
        Err(MolmerSorensenError::UnknownProfile(0))
    ));
    assert!(matches!(
        engine.step1_calibrate_motional_modes(99, &calibrations),
        Err(MolmerSorensenError::UnknownProfile(99))
    ));

    // 2. Out of sequence rejection
    assert!(matches!(
        engine.step2_measure_gate_dynamics(&telemetry),
        Err(MolmerSorensenError::StepOutOfSequence {
            expected_step: 1,
            actual_step: 0
        })
    ));

    // Execute Step 1
    engine
        .step1_calibrate_motional_modes(
            PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP,
            &calibrations,
        )
        .expect("Step 1 must succeed");

    // 3. Step 3 before Step 2 rejection
    assert!(matches!(
        engine.step3_latch_ms_state(11, &tx, &rx),
        Err(MolmerSorensenError::StepOutOfSequence {
            expected_step: 2,
            actual_step: 1
        })
    ));

    // Execute Step 2
    engine
        .step2_measure_gate_dynamics(&telemetry)
        .expect("Step 2 must succeed");

    // 4. Non-monotonic epoch progression rejection
    assert!(matches!(
        engine.step3_latch_ms_state(10, &tx, &rx),
        Err(MolmerSorensenError::NonMonotonicEpoch {
            previous: 10,
            current: 10
        })
    ));
    assert!(matches!(
        engine.step3_latch_ms_state(8, &tx, &rx),
        Err(MolmerSorensenError::NonMonotonicEpoch {
            previous: 10,
            current: 8
        })
    ));

    // 5. Identical endpoints rejection
    assert!(matches!(
        engine.step3_latch_ms_state(11, &tx, &tx),
        Err(MolmerSorensenError::IdenticalEndpoints)
    ));

    // Successful completion
    let (desc, wire) = engine
        .step3_latch_ms_state(11, &tx, &rx)
        .expect("Step 3 must succeed");
    assert_eq!(desc.epoch, 11);
    assert_eq!(wire.len(), MOLMER_SORENSEN_GATE_WIRE_LEN);
}
