#![forbid(unsafe_code)]
//! # Stage 176 Integration Tests: MEMS Cantilever Optomechanical Nanoresonator & Phonon-Polariton Mesh Engine

use hyperii_hnx::mems_nanoresonator::{
    make_test_mems_node, MemsNanoresonatorDescriptor, MemsNanoresonatorEngine,
    MemsNanoresonatorError, MemsPolaritonTelemetryEntry, MemsResonatorCalibrationEntry,
    FLAG_ALL_MEMS_STAGES, MAX_MEMS_LATENCY_NS, MEMS_NANORESONATOR_MAGIC,
    MEMS_NANORESONATOR_VERSION, MEMS_NANORESONATOR_WIRE_LEN,
    PROFILE_ALUMINUM_NITRIDE_PIEZOELECTRIC_NANOBEAM, PROFILE_DIAMOND_PHONON_POLARITON_WAVEGUIDE,
    PROFILE_SILICON_CARBIDE_NANOWIRE_CANTILEVER, PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR,
};

fn generate_test_calibrations(count: usize) -> Vec<MemsResonatorCalibrationEntry> {
    (0..count)
        .map(|i| MemsResonatorCalibrationEntry {
            resonator_index: i as u32,
            resonance_frequency_khz: 1_250 + ((i % 20) as u32) * 50,
            quality_factor_q: 150_000 + ((i % 15) as u32) * 10_000,
            effective_mass_pg: 50 + ((i % 10) as u32) * 5,
            optomechanical_coupling_khz: 450 + ((i % 10) as u32) * 20,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<MemsPolaritonTelemetryEntry> {
    (0..count)
        .map(|i| MemsPolaritonTelemetryEntry {
            resonator_index: i as u32,
            thermal_phonon_occupancy: 12 + ((i % 5) as u32),
            displacement_sensitivity_fm_rt_hz: 35 + ((i % 10) as u32),
            operating_temp_mk: 4_200,
            polariton_coherence_permille: 975 + ((i % 10) as u32),
        })
        .collect()
}

#[test]
fn integration_stage176_mems_lifecycle() {
    let profiles = [
        PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR,
        PROFILE_SILICON_CARBIDE_NANOWIRE_CANTILEVER,
        PROFILE_ALUMINUM_NITRIDE_PIEZOELECTRIC_NANOBEAM,
        PROFILE_DIAMOND_PHONON_POLARITON_WAVEGUIDE,
    ];

    let mut current_epoch = 100;
    let mut engine = MemsNanoresonatorEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_mems_node((0x10 + step_idx) as u8);
        let node_b = make_test_mems_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_mems_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), MEMS_NANORESONATOR_WIRE_LEN);
        assert_eq!(desc.magic, MEMS_NANORESONATOR_MAGIC);
        assert_eq!(desc.version, MEMS_NANORESONATOR_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_MEMS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.resonator_count, 64);
        assert!(desc.execution_latency_ns <= MAX_MEMS_LATENCY_NS);

        let decoded = MemsNanoresonatorDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage176_mems_16_point_tamper_matrix() {
    let mut engine = MemsNanoresonatorEngine::new(42);
    let node_tx = make_test_mems_node(0x31);
    let node_rx = make_test_mems_node(0x32);

    let calibrations = generate_test_calibrations(32);
    let telemetry = generate_test_telemetry(32);

    let (_desc, wire) = engine
        .execute_full_mems_lifecycle(
            PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR,
            &calibrations,
            &telemetry,
            43,
            &node_tx,
            &node_rx,
        )
        .expect("Lifecycle failure");

    let strategic_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version
        5,   // Flags
        7,   // Profile ID
        9,   // Epoch
        13,  // Resonator count
        17,  // Resonance frequency
        21,  // Quality factor Q
        25,  // Effective mass
        29,  // Optomechanical coupling
        33,  // Thermal phonons
        37,  // Operating temp
        55,  // Master HGEI byte
        87,  // Target HGEI byte
        215, // Keyed BLAKE3 MAC byte
    ];

    for &offset in &strategic_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;
        let result = MemsNanoresonatorDescriptor::from_wire_bytes(&tampered);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {offset}"
        );
    }
}

#[test]
fn integration_stage176_mems_edge_cases_and_conformance() {
    let mut engine = MemsNanoresonatorEngine::new(0);

    // Empty calibrations rejection
    assert!(matches!(
        engine.step1_calibrate_resonators(PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR, &[]),
        Err(MemsNanoresonatorError::EmptyCalibrationEntries)
    ));

    // Mismatched counts
    let cals = generate_test_calibrations(16);
    let tels = generate_test_telemetry(8);
    engine
        .step1_calibrate_resonators(PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR, &cals)
        .expect("Calibration failed");
    assert!(matches!(
        engine.step2_measure_polariton_dynamics(&tels),
        Err(MemsNanoresonatorError::MismatchedEntryCounts {
            calibrations: 16,
            telemetry: 8
        })
    ));

    // Valid telemetry
    let correct_tels = generate_test_telemetry(16);
    engine
        .step2_measure_polariton_dynamics(&correct_tels)
        .expect("Telemetry failed");

    // Endpoint collision
    let node_a = make_test_mems_node(0x99);
    assert!(matches!(
        engine.step3_latch_mems_state(1, &node_a, &node_a),
        Err(MemsNanoresonatorError::EndpointCollision)
    ));

    // Non-monotonic epoch
    let node_b = make_test_mems_node(0x88);
    assert!(matches!(
        engine.step3_latch_mems_state(0, &node_a, &node_b),
        Err(MemsNanoresonatorError::NonMonotonicEpoch {
            previous: 0,
            current: 0
        })
    ));

    // Valid latch
    let (desc, wire) = engine
        .step3_latch_mems_state(1, &node_a, &node_b)
        .expect("State latch failed");
    assert_eq!(desc.epoch, 1);
    assert_eq!(wire.len(), MEMS_NANORESONATOR_WIRE_LEN);
}
