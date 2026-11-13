#![forbid(unsafe_code)]
//! Integration tests for Stage 164: Micro-Kelvin Superconducting Kinetic Inductance Magnetometer Array & Non-Equilibrium Quasiparticle Relaxation Mesh Engine.

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    make_test_kim_node, KimQuasiparticleTelemetryEntry, KimSensorCalibrationEntry,
    KineticInductanceMagnetometerDescriptor, KineticInductanceMagnetometerEngine,
    KineticInductanceMagnetometerError, FLAG_ALL_KIM_STAGES, KINETIC_INDUCTANCE_MAGNETOMETER_MAGIC,
    KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN, MAX_KIM_LATENCY_NS, MAX_KIM_OPERATING_TEMP_MK,
    MAX_KIM_READOUT_FIDELITY_PERMILLE, MAX_KIM_SENSORS, MAX_MAGNETIC_SENSITIVITY_FT,
    MAX_QUASIPARTICLE_RELAXATION_US, MAX_RECOMBINATION_RATE_MHZ, MAX_SURFACE_INDUCTANCE_PH_SQ,
    MIN_KIM_OPERATING_TEMP_MK, MIN_KIM_READOUT_FIDELITY_PERMILLE, MIN_KIM_SENSORS,
    MIN_MAGNETIC_SENSITIVITY_FT, MIN_QUASIPARTICLE_RELAXATION_US, MIN_RECOMBINATION_RATE_MHZ,
    MIN_SURFACE_INDUCTANCE_PH_SQ, PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
    PROFILE_FREQUENCY_MULTIPLEXED_KID_MAGNETOMETER, PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_KIM,
    PROFILE_NON_EQUILIBRIUM_QUASIPARTICLE_TRAP_MESH,
};
use std::time::Instant;

fn sample_sensor_entries(count: usize) -> Vec<KimSensorCalibrationEntry> {
    (0..count)
        .map(|i| KimSensorCalibrationEntry {
            sensor_index: i as u32,
            surface_inductance_ph_sq: 600 + ((i as u32 % 25) * 40),
            recombination_rate_mhz: 180 + ((i as u32 % 20) * 15),
            bias_current_ua: 60 + ((i as u32 % 10) * 5),
            calibration_digest: [(((i + 1) * 39) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<KimQuasiparticleTelemetryEntry> {
    (0..count)
        .map(|i| KimQuasiparticleTelemetryEntry {
            sample_index: i as u32,
            magnetic_sensitivity_ft: 20 + ((i as u32 % 15) * 3),
            quasiparticle_relaxation_us: 150 + ((i as u32 % 20) * 12),
            operating_temp_mk: 30 + ((i as u32 % 10) * 2),
            readout_fidelity_permille: 965 + ((i as u32 % 10) * 3),
        })
        .collect()
}

#[test]
fn integration_stage164_kim_lifecycle() {
    let master = make_test_kim_node(0x81);
    let target = make_test_kim_node(0x82);
    let seed_key = [0xEAu8; 32];
    let engine = KineticInductanceMagnetometerEngine::new(&seed_key);

    let profiles = [
        PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
        PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_KIM,
        PROFILE_NON_EQUILIBRIUM_QUASIPARTICLE_TRAP_MESH,
        PROFILE_FREQUENCY_MULTIPLEXED_KID_MAGNETOMETER,
    ];

    let mut prev_root = [0xD4u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_sensor_entries(48);
        let telemetry = sample_telemetry_readings(48);

        let t0 = Instant::now();
        let desc = engine
            .execute_full_kim_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &telemetry,
                &master,
                &target,
                &prev_root,
            )
            .expect("Full KIM lifecycle must succeed");
        let elapsed = t0.elapsed();

        assert!(
            elapsed.as_nanos() < MAX_KIM_LATENCY_NS as u128,
            "Execution latency must remain within 10.0 ms budget"
        );

        assert_eq!(desc.magic, KINETIC_INDUCTANCE_MAGNETOMETER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_KIM_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.sensor_count, 48);
        assert_eq!(desc.tx_master_hgei, master);
        assert_eq!(desc.rx_target_hgei, target);

        assert!(desc.magnetic_sensitivity_ft >= MIN_MAGNETIC_SENSITIVITY_FT);
        assert!(desc.magnetic_sensitivity_ft <= MAX_MAGNETIC_SENSITIVITY_FT);
        assert!(desc.quasiparticle_relaxation_us >= MIN_QUASIPARTICLE_RELAXATION_US);
        assert!(desc.quasiparticle_relaxation_us <= MAX_QUASIPARTICLE_RELAXATION_US);
        assert!(desc.operating_temp_mk >= MIN_KIM_OPERATING_TEMP_MK);
        assert!(desc.operating_temp_mk <= MAX_KIM_OPERATING_TEMP_MK);
        assert!(desc.surface_inductance_ph_sq >= MIN_SURFACE_INDUCTANCE_PH_SQ);
        assert!(desc.surface_inductance_ph_sq <= MAX_SURFACE_INDUCTANCE_PH_SQ);
        assert!(desc.recombination_rate_mhz >= MIN_RECOMBINATION_RATE_MHZ);
        assert!(desc.recombination_rate_mhz <= MAX_RECOMBINATION_RATE_MHZ);
        assert!(desc.readout_fidelity_permille >= MIN_KIM_READOUT_FIDELITY_PERMILLE);
        assert!(desc.readout_fidelity_permille <= MAX_KIM_READOUT_FIDELITY_PERMILLE);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN);

        let recovered =
            KineticInductanceMagnetometerDescriptor::from_bytes(&wire, engine.mac_key())
                .expect("Wire deserialization and MAC verification must succeed");
        assert_eq!(desc, recovered);

        prev_root = desc.latched_post_kim_state_root;
    }
}

#[test]
fn integration_stage164_kim_16_point_tamper_matrix() {
    let master = make_test_kim_node(0x95);
    let target = make_test_kim_node(0x96);
    let seed_key = [0xF8u8; 32];
    let engine = KineticInductanceMagnetometerEngine::new(&seed_key);

    let cals = sample_sensor_entries(32);
    let telemetry = sample_telemetry_readings(32);
    let prev_root = [0xC5u8; 32];

    let desc = engine
        .execute_full_kim_lifecycle(
            10,
            11,
            PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
            &cals,
            &telemetry,
            &master,
            &target,
            &prev_root,
        )
        .expect("Base lifecycle execution should succeed");

    let canonical_wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // magic
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // sensor_count
        16,  // magnetic_sensitivity_ft
        20,  // quasiparticle_relaxation_us
        24,  // operating_temp_mk
        28,  // surface_inductance_ph_sq
        32,  // recombination_rate_mhz
        36,  // readout_fidelity_permille
        48,  // tx_master_hgei
        80,  // rx_target_hgei
        112, // sensors_merkle_root
        176, // latched_post_kim_state_root
    ];

    for &offset in &tamper_offsets {
        let mut tampered = canonical_wire;
        tampered[offset] ^= 0x6E;

        let result =
            KineticInductanceMagnetometerDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            result.is_err(),
            "Tampering at wire byte offset {} must be rejected, but succeeded",
            offset
        );
    }

    // Tampering MAC directly must yield MacVerificationFailed
    let mut tampered_mac = canonical_wire;
    tampered_mac[230] ^= 0xCC;
    assert_eq!(
        KineticInductanceMagnetometerDescriptor::from_bytes(&tampered_mac, engine.mac_key()),
        Err(KineticInductanceMagnetometerError::MacVerificationFailed)
    );
}

#[test]
fn integration_stage164_kim_edge_cases_and_conformance() {
    let master = make_test_kim_node(0xA1);
    let target = make_test_kim_node(0xA2);
    let seed_key = [0x0Bu8; 32];
    let engine = KineticInductanceMagnetometerEngine::new(&seed_key);

    let cals = sample_sensor_entries(20);
    let telemetry = sample_telemetry_readings(20);
    let prev_root = [0xB7u8; 32];

    assert_eq!(MIN_KIM_SENSORS, 16);
    assert_eq!(MAX_KIM_SENSORS, 4096);

    // Non-monotonic epoch check
    let res_epoch = engine.execute_full_kim_lifecycle(
        25,
        25,
        PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
        &cals,
        &telemetry,
        &master,
        &target,
        &prev_root,
    );
    assert!(matches!(
        res_epoch,
        Err(KineticInductanceMagnetometerError::NonMonotonicEpoch { .. })
    ));

    // Endpoint collision check
    let res_coll = engine.execute_full_kim_lifecycle(
        25,
        26,
        PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
        &cals,
        &telemetry,
        &master,
        &master,
        &prev_root,
    );
    assert!(matches!(
        res_coll,
        Err(KineticInductanceMagnetometerError::EndpointCollision(_))
    ));

    // Sensor count bounds underflow (< 16)
    let small_cals = sample_sensor_entries(12);
    let res_small = engine.execute_full_kim_lifecycle(
        25,
        26,
        PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
        &small_cals,
        &telemetry,
        &master,
        &target,
        &prev_root,
    );
    assert!(matches!(
        res_small,
        Err(KineticInductanceMagnetometerError::InvalidSensorCount { .. })
    ));

    // Unknown profile check
    let res_prof = engine
        .execute_full_kim_lifecycle(25, 26, 99, &cals, &telemetry, &master, &target, &prev_root);
    assert!(matches!(
        res_prof,
        Err(KineticInductanceMagnetometerError::UnknownProfile(99))
    ));

    // Merkle root deterministic verification
    let root1 = KineticInductanceMagnetometerEngine::compute_sensors_merkle_root(&cals);
    let root2 = KineticInductanceMagnetometerEngine::compute_sensors_merkle_root(&cals);
    assert_eq!(root1, root2);
    assert_ne!(root1, [0u8; 32]);

    // Check blake3 hash utility
    let hash_test = blake3_hash(b"KIM_MERKLE_TEST");
    assert_ne!(hash_test, [0u8; 32]);
}
