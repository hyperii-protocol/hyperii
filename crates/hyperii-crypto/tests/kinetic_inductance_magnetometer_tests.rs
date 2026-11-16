#![forbid(unsafe_code)]
//! # Stage 209 Integration Tests: Superconducting Kinetic Inductance Magnetometer & Magnetic Flux Noise Suppression Engine

use hyperii_crypto::kinetic_inductance_magnetometer::{
    make_test_skim_node, SkimFluxTelemetryEntry, SkimMagnetometerDescriptor,
    SkimMagnetometerEngine, SkimMagnetometerError, SkimResonatorCalibrationEntry,
    FLAG_ALL_SKIM_STAGES, MAX_SKIM_LATENCY_NS,
    PROFILE_FREQUENCY_MULTIPLEXED_KINETIC_INDUCTANCE_PROBE_ARRAY,
    PROFILE_ON_CHIP_MAGNETIC_FLUX_NOISE_ACTIVE_CANCELLATION,
    PROFILE_SUB_KELVIN_HIGH_SENSITIVITY_FEMTOTESLA_MAGNETOMETER,
    PROFILE_TOPOLOGICAL_VORTEX_PINNING_SUPERCONDUCTING_SHIELD, SKIM_MAGNETOMETER_MAGIC,
    SKIM_MAGNETOMETER_VERSION, SKIM_MAGNETOMETER_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<SkimResonatorCalibrationEntry> {
    (0..count)
        .map(|i| SkimResonatorCalibrationEntry {
            sensor_id: i as u32,
            resonance_freq_mhz: 4_000 + ((i % 20) as u32) * 50,
            kinetic_inductance_fraction_permille: 800 + ((i % 15) as u32) * 10,
            quality_factor_qi: 120_000 + ((i % 10) as u32) * 5_000,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SkimFluxTelemetryEntry> {
    (0..count)
        .map(|i| SkimFluxTelemetryEntry {
            sensor_id: i as u32,
            measured_flux_nano_phi0: 100 + ((i % 30) as u32) * 2,
            phase_shift_urad: 400 + ((i % 25) as u32) * 5,
            noise_density_nano_phi0: 5 + ((i % 10) as u32),
        })
        .collect()
}

#[test]
fn integration_stage209_skim_magnetometer_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_SUB_KELVIN_HIGH_SENSITIVITY_FEMTOTESLA_MAGNETOMETER,
        PROFILE_ON_CHIP_MAGNETIC_FLUX_NOISE_ACTIVE_CANCELLATION,
        PROFILE_FREQUENCY_MULTIPLEXED_KINETIC_INDUCTANCE_PROBE_ARRAY,
        PROFILE_TOPOLOGICAL_VORTEX_PINNING_SUPERCONDUCTING_SHIELD,
    ];

    let mut current_epoch = 100;
    let mut engine = SkimMagnetometerEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_skim_node((0x10 + step_idx) as u8);
        let node_b = make_test_skim_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_skim_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("SKIM full lifecycle execution must succeed");

        assert_eq!(wire.len(), SKIM_MAGNETOMETER_WIRE_LEN);
        assert_eq!(&wire[0..4], &SKIM_MAGNETOMETER_MAGIC);
        assert_eq!(wire[4], SKIM_MAGNETOMETER_VERSION);
        assert_eq!(wire[5], FLAG_ALL_SKIM_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_magnetometer_sensor_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_SKIM_LATENCY_NS);

        let decoded = SkimMagnetometerDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage209_skim_magnetometer_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SkimMagnetometerEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_skim_node(0x31);
    let node_b = make_test_skim_node(0x32);

    let (_desc, wire) = engine
        .execute_full_skim_lifecycle(
            PROFILE_SUB_KELVIN_HIGH_SENSITIVITY_FEMTOTESLA_MAGNETOMETER,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = SkimMagnetometerDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = SkimMagnetometerDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage209_skim_magnetometer_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SkimMagnetometerEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_skim_node(0x44);
    let node_b = make_test_skim_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_skim_lifecycle(
            PROFILE_SUB_KELVIN_HIGH_SENSITIVITY_FEMTOTESLA_MAGNETOMETER,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        SkimMagnetometerError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = SkimMagnetometerEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_skim_lifecycle(
            PROFILE_SUB_KELVIN_HIGH_SENSITIVITY_FEMTOTESLA_MAGNETOMETER,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        SkimMagnetometerError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
