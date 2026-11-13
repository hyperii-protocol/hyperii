#![forbid(unsafe_code)]
//! Integration tests for Stage 160: Micro-Kelvin Superconducting Ferromagnetic Transmon Qubit & Spin-Wave Magnon Interface Mesh Engine.

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    make_test_magnon_node, FerromagneticMagnonDescriptor, FerromagneticMagnonEngine,
    FerromagneticMagnonError, MagnonJunctionCalibrationEntry, MagnonSpectroscopyTelemetryEntry,
    FERROMAGNETIC_MAGNON_MAGIC, FERROMAGNETIC_MAGNON_WIRE_LEN, FLAG_ALL_MAGNON_STAGES,
    MAX_MAGNON_LATENCY_NS, MIN_FERROMAGNETIC_DAMPING_PPM, MIN_KITTEL_FREQUENCY_MHZ,
    MIN_MAGNON_COHERENCE_TIME_NS, MIN_MAGNON_QUBIT_COUPLING_G_MHZ, MIN_MAGNON_TEMP_MK,
    MIN_SPIN_WAVE_FIDELITY_PERMILLE, PROFILE_FERROMAGNETIC_KITTEL_TRANSDUCER,
    PROFILE_ON_CHIP_COPLANAR_MAGNON_BUS, PROFILE_SUB_KELVIN_MAGNON_ENTANGLER,
    PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<MagnonJunctionCalibrationEntry> {
    (0..count)
        .map(|i| MagnonJunctionCalibrationEntry {
            junction_index: i as u32,
            kittel_frequency_mhz: 6_000 + ((i as u32 % 30) * 150), // 6.0 GHz to 10.5 GHz
            coupling_g_mhz: 30 + ((i as u32 % 20) * 5),            // 30 to 130 MHz
            damping_alpha_ppm: 80 + ((i as u32 % 25) * 10),        // 80 to 330 ppm
            calibration_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<MagnonSpectroscopyTelemetryEntry> {
    (0..count)
        .map(|i| MagnonSpectroscopyTelemetryEntry {
            sample_index: i as u32,
            coherence_time_ns: 3_500 + ((i as u32 % 20) * 200), // 3.5 to 7.5 µs
            operating_temp_mk: 20 + ((i as u32 % 10) * 3),      // 20 to 50 mK
            spin_wave_fidelity_permille: 965 + (i as u32 % 25), // 96.5% to 99.0%
        })
        .collect()
}

#[test]
fn integration_stage160_ferromagnetic_magnon_lifecycle() {
    let master = make_test_magnon_node(0x81);
    let target = make_test_magnon_node(0x82);
    let seed_key = [0xC7u8; 32];
    let engine = FerromagneticMagnonEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let telemetry = sample_telemetry_readings(32);
    let prev_root = [0xF1u8; 32];

    let t0 = Instant::now();
    let desc = engine
        .execute_full_magnon_lifecycle(
            1,
            2,
            PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
            &cals,
            &telemetry,
            &master,
            &target,
            &prev_root,
        )
        .expect("Full magnon interface lifecycle must succeed");
    let elapsed = t0.elapsed();

    assert!(
        elapsed.as_nanos() < MAX_MAGNON_LATENCY_NS as u128,
        "Execution latency must remain within 10.0 ms budget"
    );

    assert_eq!(desc.magic, FERROMAGNETIC_MAGNON_MAGIC);
    assert_eq!(desc.flags, FLAG_ALL_MAGNON_STAGES);
    assert_eq!(desc.profile_id, PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE);
    assert_eq!(desc.epoch, 2);
    assert_eq!(desc.magnon_junctions, 32);
    assert_eq!(desc.magnon_master_hgei, master);
    assert_eq!(desc.target_node_hgei, target);

    assert!(desc.kittel_frequency_mhz >= MIN_KITTEL_FREQUENCY_MHZ);
    assert!(desc.magnon_qubit_coupling_g_mhz >= MIN_MAGNON_QUBIT_COUPLING_G_MHZ);
    assert!(desc.ferromagnetic_damping_alpha_ppm >= MIN_FERROMAGNETIC_DAMPING_PPM);
    assert!(desc.magnon_coherence_time_ns >= MIN_MAGNON_COHERENCE_TIME_NS);
    assert!(desc.operating_temp_mk >= MIN_MAGNON_TEMP_MK);
    assert!(desc.spin_wave_fidelity_permille >= MIN_SPIN_WAVE_FIDELITY_PERMILLE);

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), FERROMAGNETIC_MAGNON_WIRE_LEN);

    let recovered = FerromagneticMagnonDescriptor::from_bytes(&wire, engine.mac_key())
        .expect("Wire deserialization and MAC verification must succeed");
    assert_eq!(desc, recovered);
}

#[test]
fn integration_stage160_ferromagnetic_magnon_16_point_tamper_matrix() {
    let master = make_test_magnon_node(0x91);
    let target = make_test_magnon_node(0x92);
    let seed_key = [0xD4u8; 32];
    let engine = FerromagneticMagnonEngine::new(&seed_key);

    let cals = sample_calibration_entries(24);
    let telemetry = sample_telemetry_readings(24);
    let prev_root = [0xF2u8; 32];

    let desc = engine
        .execute_full_magnon_lifecycle(
            3,
            4,
            PROFILE_ON_CHIP_COPLANAR_MAGNON_BUS,
            &cals,
            &telemetry,
            &master,
            &target,
            &prev_root,
        )
        .expect("Lifecycle must succeed");

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), 240);

    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 48, 112, 210];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x6A;
        let result = FerromagneticMagnonDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            result.is_err(),
            "Tampering at byte offset {} must trigger verification error",
            offset
        );
    }
}

#[test]
fn integration_stage160_ferromagnetic_magnon_performance_and_edge_cases() {
    let master = make_test_magnon_node(0xA1);
    let target = make_test_magnon_node(0xA2);
    let seed_key = [0xE5u8; 32];
    let engine = FerromagneticMagnonEngine::new(&seed_key);
    let prev_root = [0xF3u8; 32];

    // 1. Min boundary (16 junctions)
    let min_cals = sample_calibration_entries(16);
    let min_readings = sample_telemetry_readings(16);
    let min_desc = engine.execute_full_magnon_lifecycle(
        10,
        11,
        PROFILE_FERROMAGNETIC_KITTEL_TRANSDUCER,
        &min_cals,
        &min_readings,
        &master,
        &target,
        &prev_root,
    );
    assert!(
        min_desc.is_ok(),
        "Min boundary of 16 junctions must succeed"
    );

    // 2. Max boundary (4096 junctions)
    let max_cals = sample_calibration_entries(4096);
    let max_readings = sample_telemetry_readings(4096);
    let max_desc = engine.execute_full_magnon_lifecycle(
        11,
        12,
        PROFILE_SUB_KELVIN_MAGNON_ENTANGLER,
        &max_cals,
        &max_readings,
        &master,
        &target,
        &prev_root,
    );
    assert!(
        max_desc.is_ok(),
        "Max boundary of 4096 junctions must succeed"
    );

    // 3. Unknown profile (99)
    let err_profile = engine.execute_full_magnon_lifecycle(
        1,
        2,
        99,
        &min_cals,
        &min_readings,
        &master,
        &target,
        &prev_root,
    );
    assert_eq!(
        err_profile,
        Err(FerromagneticMagnonError::UnknownProfile(99))
    );

    // 4. Stale epoch (offered <= previous)
    let err_epoch = engine.execute_full_magnon_lifecycle(
        5,
        5,
        PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
        &min_cals,
        &min_readings,
        &master,
        &target,
        &prev_root,
    );
    assert_eq!(
        err_epoch,
        Err(FerromagneticMagnonError::NonMonotonicEpoch {
            previous: 5,
            offered: 5
        })
    );

    // 5. Endpoint collision (Master == Target)
    let err_collision = engine.execute_full_magnon_lifecycle(
        1,
        2,
        PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
        &min_cals,
        &min_readings,
        &master,
        &master,
        &prev_root,
    );
    assert_eq!(
        err_collision,
        Err(FerromagneticMagnonError::EndpointCollision(master))
    );

    // 6. Wrong MAC key rejection
    let good_desc = min_desc.unwrap();
    let wire = good_desc.to_bytes();
    let wrong_key = [0x77u8; 32];
    let bad_mac = FerromagneticMagnonDescriptor::from_bytes(&wire, &wrong_key);
    assert_eq!(
        bad_mac,
        Err(FerromagneticMagnonError::MacVerificationFailed)
    );

    // 7. Wire truncation rejection
    let short_wire = &wire[0..210];
    let bad_len = FerromagneticMagnonDescriptor::from_bytes(short_wire, engine.mac_key());
    assert_eq!(
        bad_len,
        Err(FerromagneticMagnonError::InvalidWireLength(210))
    );

    // 8. Single leaf Merkle tree verification
    let single_cal = sample_calibration_entries(1);
    let single_root = FerromagneticMagnonEngine::compute_magnon_junctions_merkle_root(&single_cal);
    let mut expected_leaf = [0u8; 48];
    expected_leaf[0..4].copy_from_slice(&single_cal[0].junction_index.to_le_bytes());
    expected_leaf[4..8].copy_from_slice(&single_cal[0].kittel_frequency_mhz.to_le_bytes());
    expected_leaf[8..12].copy_from_slice(&single_cal[0].coupling_g_mhz.to_le_bytes());
    expected_leaf[12..16].copy_from_slice(&single_cal[0].damping_alpha_ppm.to_le_bytes());
    expected_leaf[16..48].copy_from_slice(&single_cal[0].calibration_digest);
    let expected_root = blake3_hash(&expected_leaf);

    assert_eq!(single_root, expected_root);
}
