#![forbid(unsafe_code)]
//! Integration tests for Stage 148: Cold-Atom Optical Dipole Trap Micro-Gravity Interferometer & Gradiometer Mesh Engine.

use hyperii_hnx::{
    make_test_gradiometer_node, ColdAtomGradiometerDescriptor, ColdAtomGradiometerEngine,
    ColdAtomGradiometerError, ColdAtomTrapCalibrationEntry, GravityGradiometerTelemetryEntry,
    COLD_ATOM_GRADIOMETER_MAGIC, COLD_ATOM_GRADIOMETER_WIRE_LEN, FLAG_ALL_COLD_ATOM_STAGES,
    MAX_COLD_ATOM_LATENCY_NS, PROFILE_CESIUM_133_MICROGRAVITY_DROP_TOWER,
    PROFILE_POTASSIUM_39_DUAL_SPECIES_EP, PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER,
    PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<ColdAtomTrapCalibrationEntry> {
    (0..count)
        .map(|i| ColdAtomTrapCalibrationEntry {
            shot_index: i as u32,
            ensemble_temperature_nk: 180 + ((i as u32 % 30) * 12),
            atom_number_thousands: 600 + ((i as u32 % 25) * 20),
            trap_depth_microkelvin: 30 + (i as u16 % 15),
            evaporation_efficiency_permille: 940 + (i as u16 % 30),
            calibration_digest: [(((i + 1) * 43) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_gradiometer_entries(count: usize) -> Vec<GravityGradiometerTelemetryEntry> {
    (0..count)
        .map(|i| GravityGradiometerTelemetryEntry {
            interrogation_bin: i as u16,
            interrogation_time_ms: 100 + ((i as u16 % 10) * 15),
            gravity_gradient_milli_eotvos: 2_800 + ((i as i32 % 20) * 40),
            interferometer_phase_micro_rad: 1_200 + ((i as i32 % 30) * 70),
            contrast_permille: 800 + (i as u16 % 40),
            telemetry_digest: [(((i + 1) * 61) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage148_cold_atom_gradiometer_lifecycle() {
    let sensor = make_test_gradiometer_node(0x1C);
    let baseline = make_test_gradiometer_node(0x2C);

    let mut engine = ColdAtomGradiometerEngine::new(0);

    let cal_entries = sample_calibration_entries(64);
    let grad_entries = sample_gradiometer_entries(8);

    let desc = engine
        .execute_full_gradiometer_lifecycle(
            PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER,
            1,
            sensor,
            baseline,
            &cal_entries,
            180,
            &grad_entries,
            100,
            2_800,
            150,
            800,
        )
        .expect("Full cold-atom gradiometer lifecycle should succeed");

    assert_eq!(desc.magic, COLD_ATOM_GRADIOMETER_MAGIC);
    assert_eq!(desc.flags, FLAG_ALL_COLD_ATOM_STAGES);
    assert_eq!(
        desc.gradiometer_profile,
        PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER
    );
    assert_eq!(desc.gradiometer_epoch, 1);
    assert_eq!(desc.sample_count, 64);
    assert_eq!(desc.ensemble_temperature_nk, 180);
    assert_eq!(desc.interrogation_time_ms, 100);
    assert_eq!(desc.gravity_gradient_milli_eotvos, 2_800);
    assert_eq!(desc.baseline_separation_cm, 150);
    assert_eq!(desc.interferometer_contrast_permille, 800);
    assert!(desc.execution_latency_ns <= MAX_COLD_ATOM_LATENCY_NS);

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), COLD_ATOM_GRADIOMETER_WIRE_LEN);

    let parsed = ColdAtomGradiometerDescriptor::from_wire_bytes(&wire)
        .expect("Wire deserialization should succeed");
    assert_eq!(desc, parsed);
}

#[test]
fn integration_stage148_cold_atom_gradiometer_tamper_matrix() {
    let sensor = make_test_gradiometer_node(0x3C);
    let baseline = make_test_gradiometer_node(0x4C);

    let mut engine = ColdAtomGradiometerEngine::new(0);

    let cal_entries = sample_calibration_entries(32);
    let grad_entries = sample_gradiometer_entries(4);

    let desc = engine
        .execute_full_gradiometer_lifecycle(
            PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM,
            1,
            sensor,
            baseline,
            &cal_entries,
            120,
            &grad_entries,
            150,
            3_500,
            200,
            850,
        )
        .expect("Full lifecycle should succeed");

    let canonical_wire = desc.to_wire_bytes();

    // Wire length check
    assert!(matches!(
        ColdAtomGradiometerDescriptor::from_wire_bytes(&canonical_wire[..239]),
        Err(ColdAtomGradiometerError::WireLengthMismatch { .. })
    ));

    // 16-point tamper rejection matrix
    let tamper_points = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        2,   // Magic byte 2
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile MSB
        7,   // Profile LSB
        8,   // Epoch byte
        12,  // Sample count
        16,  // Temperature nK
        20,  // Interrogation time ms
        24,  // Gradient mE
        28,  // Baseline cm
        40,  // Sensor HGEI
        208, // Keyed MAC
    ];

    for &offset in &tamper_points {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0x55;
        let result = ColdAtomGradiometerDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }
}

#[test]
fn integration_stage148_cold_atom_gradiometer_latency_and_regression() {
    let sensor = make_test_gradiometer_node(0x5C);
    let baseline = make_test_gradiometer_node(0x6C);

    let mut engine = ColdAtomGradiometerEngine::new(0);

    let cal_entries = sample_calibration_entries(128);
    let grad_entries = sample_gradiometer_entries(16);

    let profiles = [
        PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER,
        PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM,
        PROFILE_CESIUM_133_MICROGRAVITY_DROP_TOWER,
        PROFILE_POTASSIUM_39_DUAL_SPECIES_EP,
    ];

    let mut current_epoch = 0;
    for &profile in &profiles {
        let next_epoch = current_epoch + 1;
        let start = Instant::now();

        let desc = engine
            .execute_full_gradiometer_lifecycle(
                profile,
                next_epoch,
                sensor,
                baseline,
                &cal_entries,
                90,
                &grad_entries,
                180,
                4_000,
                250,
                880,
            )
            .expect("Lifecycle should succeed across all profiles");

        let duration = start.elapsed();
        assert!(
            duration.as_nanos() as u64 <= MAX_COLD_ATOM_LATENCY_NS,
            "Execution latency must remain within 10ms SLO budget"
        );
        assert_eq!(desc.gradiometer_profile, profile);
        assert_eq!(desc.gradiometer_epoch, next_epoch);

        current_epoch = next_epoch;
    }

    // Attempt epoch regression
    let err = engine.execute_full_gradiometer_lifecycle(
        PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER,
        current_epoch, // equal epoch is rejected
        sensor,
        baseline,
        &cal_entries,
        90,
        &grad_entries,
        180,
        4_000,
        250,
        880,
    );
    assert!(matches!(
        err,
        Err(ColdAtomGradiometerError::NonMonotonicGradiometerEpoch { .. })
    ));
}
