#![forbid(unsafe_code)]
//! # Stage 175 Integration Tests: Diamond Nitrogen-Vacancy (NV) Center Quantum Magnetometry & Low-Frequency Spin Resonance Mesh Engine

use hyperii_crypto::diamond_nv_magnetometry::{
    make_test_diamond_nv_node, DiamondNvCalibrationEntry, DiamondNvDescriptor, DiamondNvEngine,
    DiamondNvError, DiamondNvTelemetryEntry, DIAMOND_NV_MAGNETOMETRY_MAGIC,
    DIAMOND_NV_MAGNETOMETRY_VERSION, DIAMOND_NV_MAGNETOMETRY_WIRE_LEN, FLAG_ALL_NV_STAGES,
    MAX_NV_LATENCY_NS, PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE,
    PROFILE_HIGH_PRESSURE_HIGH_TEMPERATURE_HPHT_NV, PROFILE_ISOTOPICALLY_PURIFIED_CARBON12_NV_MEM,
    PROFILE_SINGLE_NV_NANODIAMOND_SCANNING_PROBE,
};

fn generate_test_calibrations(count: usize) -> Vec<DiamondNvCalibrationEntry> {
    (0..count)
        .map(|i| DiamondNvCalibrationEntry {
            center_index: i as u32,
            zero_field_splitting_mhz: 2_870 + ((i % 5) as u32),
            odmr_contrast_permille: 100 + ((i % 20) as u32) * 5,
            spin_dephasing_time_ns: 20_000 + ((i % 15) as u32) * 1_000,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<DiamondNvTelemetryEntry> {
    (0..count)
        .map(|i| DiamondNvTelemetryEntry {
            center_index: i as u32,
            zeeman_splitting_khz: 14_000 + ((i % 20) as u32) * 500,
            magnetic_sensitivity_pt: 100 + ((i % 15) as u32) * 10,
            operating_temp_mk: 300_000,
        })
        .collect()
}

#[test]
fn integration_stage175_diamond_nv_lifecycle() {
    let profiles = [
        PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE,
        PROFILE_SINGLE_NV_NANODIAMOND_SCANNING_PROBE,
        PROFILE_ISOTOPICALLY_PURIFIED_CARBON12_NV_MEM,
        PROFILE_HIGH_PRESSURE_HIGH_TEMPERATURE_HPHT_NV,
    ];

    let mut current_epoch = 100;
    let mut engine = DiamondNvEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_diamond_nv_node((0x10 + step_idx) as u8);
        let node_b = make_test_diamond_nv_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(64);
        let telemetry = generate_test_telemetry(64);

        let (desc, wire) = engine
            .execute_full_nv_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), DIAMOND_NV_MAGNETOMETRY_WIRE_LEN);
        assert_eq!(desc.magic, DIAMOND_NV_MAGNETOMETRY_MAGIC);
        assert_eq!(desc.version, DIAMOND_NV_MAGNETOMETRY_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_NV_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.nv_center_count, 64);
        assert!(desc.execution_latency_ns <= MAX_NV_LATENCY_NS);

        let decoded =
            DiamondNvDescriptor::from_wire_bytes(&wire).expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage175_diamond_nv_16_point_tamper_matrix() {
    let mut engine = DiamondNvEngine::new(42);
    let node_tx = make_test_diamond_nv_node(0x31);
    let node_rx = make_test_diamond_nv_node(0x32);

    let calibrations = generate_test_calibrations(32);
    let telemetry = generate_test_telemetry(32);

    let (_desc, wire) = engine
        .execute_full_nv_lifecycle(
            PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE,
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
        13,  // NV center count
        17,  // Zero-field splitting
        21,  // Zeeman splitting
        25,  // Magnetic sensitivity
        29,  // ODMR contrast
        33,  // Operating temp
        37,  // Spin dephasing time
        55,  // Master HGEI byte
        87,  // Target HGEI byte
        215, // Keyed BLAKE3 MAC byte
    ];

    for &offset in &strategic_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;
        let result = DiamondNvDescriptor::from_wire_bytes(&tampered);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {offset}"
        );
    }
}

#[test]
fn integration_stage175_diamond_nv_edge_cases_and_conformance() {
    let mut engine = DiamondNvEngine::new(0);

    // Empty calibrations rejection
    assert!(matches!(
        engine.step1_calibrate_nv_centers(PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE, &[]),
        Err(DiamondNvError::EmptyCalibrationEntries)
    ));

    // Mismatched counts
    let cals = generate_test_calibrations(16);
    let tels = generate_test_telemetry(8);
    engine
        .step1_calibrate_nv_centers(PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE, &cals)
        .expect("Calibration failed");
    assert!(matches!(
        engine.step2_measure_magnetic_resonance(&tels),
        Err(DiamondNvError::MismatchedEntryCounts {
            calibrations: 16,
            telemetry: 8
        })
    ));

    // Valid telemetry
    let correct_tels = generate_test_telemetry(16);
    engine
        .step2_measure_magnetic_resonance(&correct_tels)
        .expect("Telemetry failed");

    // Endpoint collision
    let node_a = make_test_diamond_nv_node(0x99);
    assert!(matches!(
        engine.step3_latch_nv_state(1, &node_a, &node_a),
        Err(DiamondNvError::EndpointCollision)
    ));

    // Non-monotonic epoch
    let node_b = make_test_diamond_nv_node(0x88);
    assert!(matches!(
        engine.step3_latch_nv_state(0, &node_a, &node_b),
        Err(DiamondNvError::NonMonotonicEpoch {
            previous: 0,
            current: 0
        })
    ));

    // Valid latch
    let (desc, wire) = engine
        .step3_latch_nv_state(1, &node_a, &node_b)
        .expect("State latch failed");
    assert_eq!(desc.epoch, 1);
    assert_eq!(wire.len(), DIAMOND_NV_MAGNETOMETRY_WIRE_LEN);
}
