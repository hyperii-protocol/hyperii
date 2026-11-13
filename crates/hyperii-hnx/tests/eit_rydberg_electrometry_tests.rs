#![forbid(unsafe_code)]
//! # Stage 172 Integration Tests: Electromagnetically Induced Transparency (EIT) Rydberg Atom Quantum Microwave Electrometry & Optical Transduction Mesh Engine
//!
//! Master Specification Chapter 3, 156, Table 13.7 (`CONF-154`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-403`).

use hyperii_hnx::eit_rydberg_electrometry::{
    make_test_eit_rydberg_node, EitRydbergCalibrationEntry, EitRydbergElectrometryDescriptor,
    EitRydbergElectrometryEngine, EitRydbergError, EitRydbergTelemetryEntry,
    EIT_RYDBERG_ELECTROMETRY_MAGIC, EIT_RYDBERG_ELECTROMETRY_VERSION,
    EIT_RYDBERG_ELECTROMETRY_WIRE_LEN, FLAG_ALL_EIT_RYDBERG_STAGES, MAX_EIT_RYDBERG_LATENCY_NS,
    PROFILE_CESIUM_133_D1_HIGH_PRINCIPAL_QUANTUM_LATTICE,
    PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_RYDBERG_CELL,
    PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL,
    PROFILE_STRONTIUM_88_ALKALINE_EARTH_RYDBERG_ARRAY,
};

fn generate_test_calibrations(count: usize) -> Vec<EitRydbergCalibrationEntry> {
    (0..count)
        .map(|i| EitRydbergCalibrationEntry {
            channel_index: i as u32,
            principal_quantum_number_n: 50 + ((i % 20) as u32),
            probe_wavelength_pm: 780_000 + ((i % 10) as u32) * 50,
            coupling_wavelength_pm: 480_000 + ((i % 10) as u32) * 50,
            rabi_frequency_mhz: 25 + ((i % 15) as u32),
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<EitRydbergTelemetryEntry> {
    (0..count)
        .map(|i| EitRydbergTelemetryEntry {
            channel_index: i as u32,
            autler_townes_splitting_khz: 20_000 + ((i % 10) as u32) * 500,
            electric_field_uv_per_cm: 3_000 + ((i % 15) as u32) * 100,
            cell_temperature_mk: 295_000 + ((i % 5) as u32) * 1_000,
            transduction_fidelity_permille: 960 + ((i % 25) as u32),
        })
        .collect()
}

#[test]
fn integration_stage172_eit_rydberg_lifecycle() {
    let profiles = [
        PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL,
        PROFILE_CESIUM_133_D1_HIGH_PRINCIPAL_QUANTUM_LATTICE,
        PROFILE_STRONTIUM_88_ALKALINE_EARTH_RYDBERG_ARRAY,
        PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_RYDBERG_CELL,
    ];

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = EitRydbergElectrometryEngine::new((idx as u32) * 10);
        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);
        let tx = make_test_eit_rydberg_node(0x20 + idx as u8);
        let rx = make_test_eit_rydberg_node(0x60 + idx as u8);

        let target_epoch = (idx as u32) * 10 + 1;
        let (desc, wire) = engine
            .execute_full_eit_rydberg_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                target_epoch,
                &tx,
                &rx,
            )
            .expect("Stage 172 EIT Rydberg lifecycle must succeed");

        assert_eq!(desc.magic, EIT_RYDBERG_ELECTROMETRY_MAGIC);
        assert_eq!(desc.version, EIT_RYDBERG_ELECTROMETRY_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_EIT_RYDBERG_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, target_epoch);
        assert_eq!(desc.channel_count, 32);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert!(desc.execution_latency_ns <= MAX_EIT_RYDBERG_LATENCY_NS);

        assert_eq!(wire.len(), EIT_RYDBERG_ELECTROMETRY_WIRE_LEN);
        let parsed = EitRydbergElectrometryDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, parsed);
    }
}

#[test]
fn integration_stage172_eit_rydberg_16_point_tamper_matrix() {
    let mut engine = EitRydbergElectrometryEngine::new(0);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let tx = make_test_eit_rydberg_node(0xCC);
    let rx = make_test_eit_rydberg_node(0xDD);

    let (_desc, canonical_wire) = engine
        .execute_full_eit_rydberg_lifecycle(
            PROFILE_CESIUM_133_D1_HIGH_PRINCIPAL_QUANTUM_LATTICE,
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
        12,  // Point 7: Channel count
        16,  // Point 8: Principal quantum number n
        20,  // Point 9: Probe wavelength
        24,  // Point 10: Autler-Townes splitting
        28,  // Point 11: Electric field
        32,  // Point 12: Cell temperature
        36,  // Point 13: Transduction fidelity
        48,  // Point 14: TX master HGEI
        80,  // Point 15: RX target HGEI
        225, // Point 16: Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0x5A;
        let res = EitRydbergElectrometryDescriptor::from_wire_bytes(&corrupted);
        assert!(
            res.is_err(),
            "Corruption at offset {offset} must fail integrity verification"
        );
    }
}

#[test]
fn integration_stage172_eit_rydberg_edge_cases_and_conformance() {
    let mut engine = EitRydbergElectrometryEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);
    let tx = make_test_eit_rydberg_node(0x01);
    let rx = make_test_eit_rydberg_node(0x02);

    // 1. Unknown profile rejection
    assert!(matches!(
        engine.step1_calibrate_eit_rydberg_states(0, &calibrations),
        Err(EitRydbergError::UnknownProfile(0))
    ));
    assert!(matches!(
        engine.step1_calibrate_eit_rydberg_states(99, &calibrations),
        Err(EitRydbergError::UnknownProfile(99))
    ));

    // 2. Out of sequence rejection
    assert!(matches!(
        engine.step2_measure_autler_townes_splitting(&telemetry),
        Err(EitRydbergError::StepOutOfSequence {
            expected_step: 1,
            actual_step: 0
        })
    ));

    // Execute Step 1
    engine
        .step1_calibrate_eit_rydberg_states(
            PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL,
            &calibrations,
        )
        .expect("Step 1 must succeed");

    // 3. Step 3 before Step 2 rejection
    assert!(matches!(
        engine.step3_latch_rydberg_state(11, &tx, &rx),
        Err(EitRydbergError::StepOutOfSequence {
            expected_step: 2,
            actual_step: 1
        })
    ));

    // Execute Step 2
    engine
        .step2_measure_autler_townes_splitting(&telemetry)
        .expect("Step 2 must succeed");

    // 4. Non-monotonic epoch progression rejection
    assert!(matches!(
        engine.step3_latch_rydberg_state(10, &tx, &rx),
        Err(EitRydbergError::NonMonotonicEpoch {
            previous: 10,
            current: 10
        })
    ));
    assert!(matches!(
        engine.step3_latch_rydberg_state(8, &tx, &rx),
        Err(EitRydbergError::NonMonotonicEpoch {
            previous: 10,
            current: 8
        })
    ));

    // 5. Identical endpoints rejection
    assert!(matches!(
        engine.step3_latch_rydberg_state(11, &tx, &tx),
        Err(EitRydbergError::IdenticalEndpoints)
    ));

    // Successful completion
    let (desc, wire) = engine
        .step3_latch_rydberg_state(11, &tx, &rx)
        .expect("Step 3 must succeed");
    assert_eq!(desc.epoch, 11);
    assert_eq!(wire.len(), EIT_RYDBERG_ELECTROMETRY_WIRE_LEN);
}
