#![forbid(unsafe_code)]
//! Integration tests for Stage 150: Micro-Kelvin Superconducting Optomechanical Accelerometer & Quantum Inertial Navigation Mesh Engine.

use hyperii_hnx::{
    make_test_inertial_node, InertialTrajectoryTrackingEntry, QuantumInertialNavigationDescriptor,
    QuantumInertialNavigationEngine, QuantumInertialNavigationError,
    SuperconductingTestMassCalibrationEntry, FLAG_ALL_INERTIAL_STAGES,
    MAX_ACCEL_SENSITIVITY_NANO_G, MAX_AMBIENT_TEMPERATURE_MK, MAX_INERTIAL_LATENCY_NS,
    MAX_MECHANICAL_FREQ_HZ, MAX_MECHANICAL_Q_FACTOR, MAX_OPTICAL_CAV_FINESSE,
    MAX_POSITION_DRIFT_NM_PER_S, MIN_ACCEL_SENSITIVITY_NANO_G, MIN_AMBIENT_TEMPERATURE_MK,
    MIN_MECHANICAL_FREQ_HZ, MIN_MECHANICAL_Q_FACTOR, MIN_OPTICAL_CAV_FINESSE,
    MIN_POSITION_DRIFT_NM_PER_S, PROFILE_FUSED_SILICA_MONOLITHIC_PENDULUM,
    PROFILE_LEVITATED_NANOPARTICLE_PAUL_TRAP, PROFILE_NIOBIUM_SUPERCONDUCTING_CAVITY,
    PROFILE_SILICON_OPTOMECHANICAL_CRYSTAL, QUANTUM_INERTIAL_NAVIGATION_MAGIC,
    QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<SuperconductingTestMassCalibrationEntry> {
    (0..count)
        .map(|i| SuperconductingTestMassCalibrationEntry {
            node_index: i as u32,
            ambient_temperature_mk: 25 + ((i as u32 % 10) * 2),
            mechanical_frequency_hz: 150 + ((i as u32 % 20) * 10),
            mechanical_q_factor: 2_000_000 + ((i as u32 % 15) * 50_000),
            optical_finesse: 80_000 + ((i as u32 % 25) * 1_000),
            calibration_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_trajectory_readings(count: usize) -> Vec<InertialTrajectoryTrackingEntry> {
    (0..count)
        .map(|i| InertialTrajectoryTrackingEntry {
            sample_index: i as u32,
            accel_sensitivity_nano_g: 20 + ((i as u32 % 15) * 2),
            position_drift_nm_per_s: 60 + ((i as u32 % 20) * 3),
            triaxial_norm_micro_g: 980_665,
            fringe_contrast_permille: 960 + (i as u16 % 15),
            velocity_random_walk_ug_rth: 15 + (i as u16 % 5),
        })
        .collect()
}

#[test]
fn integration_stage150_quantum_inertial_navigation_lifecycle() {
    let origin_node = make_test_inertial_node(0x15);
    let dest_node = make_test_inertial_node(0x25);

    let seed_key = [0x5Du8; 32];
    let engine = QuantumInertialNavigationEngine::new(&seed_key);

    let profiles = [
        PROFILE_NIOBIUM_SUPERCONDUCTING_CAVITY,
        PROFILE_FUSED_SILICA_MONOLITHIC_PENDULUM,
        PROFILE_SILICON_OPTOMECHANICAL_CRYSTAL,
        PROFILE_LEVITATED_NANOPARTICLE_PAUL_TRAP,
    ];

    let mut prev_root = [0x12u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(48);
        let readings = sample_trajectory_readings(48);

        let desc = engine
            .execute_full_navigation_lifecycle(
                epoch - 1,
                epoch,
                profile,
                30,
                &cals,
                &readings,
                &origin_node,
                &dest_node,
                &prev_root,
            )
            .expect("Inertial navigation lifecycle must succeed");

        assert_eq!(desc.magic, QUANTUM_INERTIAL_NAVIGATION_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_INERTIAL_STAGES);
        assert_eq!(desc.sensor_profile, profile);
        assert_eq!(desc.sensor_epoch, epoch);
        assert_eq!(desc.node_count, 48);
        assert_eq!(desc.ambient_temperature_mk, 30);
        assert!(desc.ambient_temperature_mk >= MIN_AMBIENT_TEMPERATURE_MK);
        assert!(desc.ambient_temperature_mk <= MAX_AMBIENT_TEMPERATURE_MK);
        assert!(desc.mechanical_frequency_hz >= MIN_MECHANICAL_FREQ_HZ);
        assert!(desc.mechanical_frequency_hz <= MAX_MECHANICAL_FREQ_HZ);
        assert!(desc.mechanical_q_factor >= MIN_MECHANICAL_Q_FACTOR);
        assert!(desc.mechanical_q_factor <= MAX_MECHANICAL_Q_FACTOR);
        assert!(desc.optical_finesse >= MIN_OPTICAL_CAV_FINESSE);
        assert!(desc.optical_finesse <= MAX_OPTICAL_CAV_FINESSE);
        assert!(desc.accel_sensitivity_nano_g >= MIN_ACCEL_SENSITIVITY_NANO_G);
        assert!(desc.accel_sensitivity_nano_g <= MAX_ACCEL_SENSITIVITY_NANO_G);
        assert!(desc.position_drift_nm_per_s >= MIN_POSITION_DRIFT_NM_PER_S);
        assert!(desc.position_drift_nm_per_s <= MAX_POSITION_DRIFT_NM_PER_S);
        assert!(desc.execution_latency_ns <= MAX_INERTIAL_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN);

        let parsed = QuantumInertialNavigationDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire decoding and MAC verification must pass");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_navigation_state_root;
    }
}

#[test]
fn integration_stage150_quantum_inertial_navigation_tamper_matrix() {
    let origin_node = make_test_inertial_node(0x35);
    let dest_node = make_test_inertial_node(0x45);

    let seed_key = [0x7Eu8; 32];
    let engine = QuantumInertialNavigationEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_trajectory_readings(32);
    let prev_root = [0x23u8; 32];

    let desc = engine
        .execute_full_navigation_lifecycle(
            0,
            1,
            PROFILE_NIOBIUM_SUPERCONDUCTING_CAVITY,
            40,
            &cals,
            &readings,
            &origin_node,
            &dest_node,
            &prev_root,
        )
        .expect("Navigation setup should succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile byte
        9,   // Sensor epoch byte
        13,  // Node count byte
        17,  // Ambient temperature byte
        21,  // Mechanical frequency byte
        25,  // Mechanical Q-factor byte
        29,  // Optical finesse byte
        33,  // Acceleration sensitivity byte
        37,  // Position drift byte
        49,  // Origin HGEI identity byte
        81,  // Destination HGEI identity byte
        220, // MAC signature byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = QuantumInertialNavigationDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Decryption/verification must reject tampered byte at offset {offset}"
        );
    }
}

#[test]
fn integration_stage150_quantum_inertial_navigation_latency_and_regression() {
    let origin_node = make_test_inertial_node(0x75);
    let dest_node = make_test_inertial_node(0x85);

    let seed_key = [0x8Fu8; 32];
    let engine = QuantumInertialNavigationEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_trajectory_readings(32);
    let prev_root = [0x34u8; 32];

    let start = Instant::now();
    let desc = engine
        .execute_full_navigation_lifecycle(
            0,
            1,
            PROFILE_LEVITATED_NANOPARTICLE_PAUL_TRAP,
            50,
            &cals,
            &readings,
            &origin_node,
            &dest_node,
            &prev_root,
        )
        .expect("Navigation lifecycle must succeed");
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_nanos() as u64 <= MAX_INERTIAL_LATENCY_NS,
        "Total runtime ({:?}) must be under 10.0ms SLO budget",
        elapsed
    );
    assert!(desc.execution_latency_ns <= MAX_INERTIAL_LATENCY_NS);

    // Endpoint collision regression
    let collision_err = engine.execute_full_navigation_lifecycle(
        0,
        1,
        PROFILE_LEVITATED_NANOPARTICLE_PAUL_TRAP,
        50,
        &cals,
        &readings,
        &origin_node,
        &origin_node,
        &prev_root,
    );
    assert!(matches!(
        collision_err,
        Err(QuantumInertialNavigationError::EndpointCollision(_))
    ));

    // Non-monotonic epoch regression
    let epoch_err = engine.execute_full_navigation_lifecycle(
        10,
        10,
        PROFILE_LEVITATED_NANOPARTICLE_PAUL_TRAP,
        50,
        &cals,
        &readings,
        &origin_node,
        &dest_node,
        &prev_root,
    );
    assert!(matches!(
        epoch_err,
        Err(QuantumInertialNavigationError::NonMonotonicEpoch { .. })
    ));
}
