#![forbid(unsafe_code)]
//! Integration tests for Stage 144: Sub-Millikelvin Diamagnetic Superconducting Gravimeter & Inertial Sensor Mesh Engine.

use hyperii_hnx::{
    make_test_gravimeter_node, LevitationFieldCalibrationEntry,
    SuperconductingGravimeterDescriptor, SuperconductingGravimeterEngine,
    SuperconductingGravimeterError, TidalGravimetricTelemetryEntry, FLAG_ALL_GRAVIMETER_STAGES,
    MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS, PROFILE_HIGH_TC_YBCO_MAGNETIC_TRAP,
    PROFILE_HYBRID_OPTOMECHANICAL_SQUID, PROFILE_LEAD_COATED_SAPPHIRE_TEST_MASS,
    PROFILE_NIOBIUM_MEISSNER_SPHERE, SUPERCONDUCTING_GRAVIMETER_MAGIC,
    SUPERCONDUCTING_GRAVIMETER_WIRE_LEN,
};
use std::time::Instant;

fn sample_levitation_entries(count: usize) -> Vec<LevitationFieldCalibrationEntry> {
    (0..count)
        .map(|i| LevitationFieldCalibrationEntry {
            sample_index: i as u32,
            levitation_current_milliamp: 3_000 + ((i as u32 % 40) * 15),
            magnetic_gradient_millitesla_per_m: 900 + ((i as u32 % 30) * 10),
            operating_temperature_millikelvin: 15 + (i as u16 % 10),
            coil_persistence_ratio_permille: 999,
            sample_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_tidal_telemetry_entries(count: usize) -> Vec<TidalGravimetricTelemetryEntry> {
    (0..count)
        .map(|i| TidalGravimetricTelemetryEntry {
            epoch_bin: i as u16,
            apparent_acceleration_nano_g: 180 + ((i as u32 % 25) * 4),
            seismic_rejection_db: 100 + (i as u16 % 15),
            squid_flux_noise_micro_phi0: 4 + (i as u32 % 2),
            drift_rate_nano_g_per_day: 10 + (i as u16 % 3),
            entry_digest: [(((i + 1) * 43) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage144_superconducting_gravimeter_lifecycle() {
    let station = make_test_gravimeter_node(0x15);
    let aggregator = make_test_gravimeter_node(0x25);

    let mut engine = SuperconductingGravimeterEngine::new(0);

    let cal_entries = sample_levitation_entries(64);
    let tidal_entries = sample_tidal_telemetry_entries(8);

    let desc = engine
        .execute_full_gravimeter_lifecycle(
            PROFILE_NIOBIUM_MEISSNER_SPHERE,
            1,
            station,
            aggregator,
            &cal_entries,
            3_000,
            15,
            &tidal_entries,
            180,
            100,
        )
        .expect("Full gravimeter lifecycle should succeed");

    assert_eq!(desc.magic, SUPERCONDUCTING_GRAVIMETER_MAGIC);
    assert_eq!(desc.flags, FLAG_ALL_GRAVIMETER_STAGES);
    assert_eq!(desc.gravimeter_profile, PROFILE_NIOBIUM_MEISSNER_SPHERE);
    assert_eq!(desc.gravimeter_epoch, 1);
    assert_eq!(desc.sample_count, 64);
    assert_eq!(desc.levitation_current_milliamp, 3_000);
    assert_eq!(desc.operating_temperature_millikelvin, 15);
    assert_eq!(desc.gravitational_sensitivity_nano_g, 180);
    assert_eq!(desc.seismic_isolation_db, 100);
    assert!(desc.execution_latency_ns <= MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS);

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), SUPERCONDUCTING_GRAVIMETER_WIRE_LEN);

    let parsed = SuperconductingGravimeterDescriptor::from_wire_bytes(&wire)
        .expect("Wire deserialization should succeed");
    assert_eq!(desc, parsed);
}

#[test]
fn integration_stage144_superconducting_gravimeter_tamper_matrix() {
    let station = make_test_gravimeter_node(0x35);
    let aggregator = make_test_gravimeter_node(0x45);

    let mut engine = SuperconductingGravimeterEngine::new(0);

    let cal_entries = sample_levitation_entries(64);
    let tidal_entries = sample_tidal_telemetry_entries(4);

    let desc = engine
        .execute_full_gravimeter_lifecycle(
            PROFILE_LEAD_COATED_SAPPHIRE_TEST_MASS,
            1,
            station,
            aggregator,
            &cal_entries,
            2_200,
            20,
            &tidal_entries,
            210,
            95,
        )
        .expect("Full lifecycle should succeed");

    let canonical_wire = desc.to_wire_bytes();

    // Wire length check
    assert!(matches!(
        SuperconductingGravimeterDescriptor::from_wire_bytes(&canonical_wire[..239]),
        Err(SuperconductingGravimeterError::WireLengthMismatch { .. })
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
        16,  // Sensitivity nano-g
        20,  // Levitation current
        24,  // Operating temp
        36,  // Station HGEI
        100, // Merkle root
        208, // Keyed MAC
    ];

    for &offset in &tamper_points {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0xAA;
        let result = SuperconductingGravimeterDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }
}

#[test]
fn integration_stage144_superconducting_gravimeter_latency_and_regression() {
    let station = make_test_gravimeter_node(0x55);
    let aggregator = make_test_gravimeter_node(0x65);

    let mut engine = SuperconductingGravimeterEngine::new(0);

    let cal_entries = sample_levitation_entries(128);
    let tidal_entries = sample_tidal_telemetry_entries(16);

    let profiles = [
        PROFILE_NIOBIUM_MEISSNER_SPHERE,
        PROFILE_LEAD_COATED_SAPPHIRE_TEST_MASS,
        PROFILE_HIGH_TC_YBCO_MAGNETIC_TRAP,
        PROFILE_HYBRID_OPTOMECHANICAL_SQUID,
    ];

    let mut current_epoch = 0;
    for &profile in &profiles {
        let next_epoch = current_epoch + 1;
        let start = Instant::now();

        let desc = engine
            .execute_full_gravimeter_lifecycle(
                profile,
                next_epoch,
                station,
                aggregator,
                &cal_entries,
                2_800,
                30,
                &tidal_entries,
                160,
                105,
            )
            .expect("Lifecycle should succeed across all profiles");

        let duration = start.elapsed();
        assert!(
            duration.as_nanos() as u64 <= MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS,
            "Execution latency must remain within 10ms SLO budget"
        );
        assert_eq!(desc.gravimeter_profile, profile);
        assert_eq!(desc.gravimeter_epoch, next_epoch);

        current_epoch = next_epoch;
    }

    // Attempt epoch regression
    let err = engine.execute_full_gravimeter_lifecycle(
        PROFILE_NIOBIUM_MEISSNER_SPHERE,
        current_epoch, // equal epoch is rejected
        station,
        aggregator,
        &cal_entries,
        2_800,
        30,
        &tidal_entries,
        160,
        105,
    );
    assert!(matches!(
        err,
        Err(SuperconductingGravimeterError::NonMonotonicGravimeterEpoch { .. })
    ));
}
