#![forbid(unsafe_code)]
//! Integration tests for Stage 158: Micro-Kelvin Superconducting Quantum Interference Filter (SQIF) High-Dynamic-Range Absolute RF Magnetometer & Wideband Receiver Mesh Engine.

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    make_test_sqif_node, SqifCellCalibrationEntry, SqifRfSpectroscopyTelemetryEntry,
    SuperconductingSqifDescriptor, SuperconductingSqifEngine, SuperconductingSqifError,
    FLAG_ALL_SQIF_STAGES, MAX_DYNAMIC_RANGE_DB, MAX_NOISE_TEMP_MK, MAX_RF_BANDWIDTH_MHZ,
    MAX_SQIF_CELLS, MAX_SQIF_LATENCY_NS, MAX_SQIF_SENSITIVITY_FT, MAX_SQIF_TEMP_MK,
    MAX_TRANSFER_VOLTAGE_UV, MIN_DYNAMIC_RANGE_DB, MIN_NOISE_TEMP_MK, MIN_RF_BANDWIDTH_MHZ,
    MIN_SQIF_CELLS, MIN_SQIF_SENSITIVITY_FT, MIN_SQIF_TEMP_MK, MIN_TRANSFER_VOLTAGE_UV,
    PROFILE_DIFFERENTIAL_BALANCED_RF_SQIF, PROFILE_HIGH_TC_YBCO_BIEXPONENTIAL_SQIF,
    PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY, PROFILE_SUB_KELVIN_WIDEBAND_E_FIELD_SQIF,
    SUPERCONDUCTING_SQIF_MAGIC, SUPERCONDUCTING_SQIF_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<SqifCellCalibrationEntry> {
    (0..count)
        .map(|i| SqifCellCalibrationEntry {
            cell_index: i as u32,
            loop_area_um2: 12 + ((i as u32 % 25) * 12),
            critical_current_ua: 30 + ((i as u32 % 15) * 6),
            normal_resistance_mohm: 250 + ((i as u32 % 20) * 40),
            loop_inductance_ph: 50 + ((i as u32 % 10) * 12),
            calibration_digest: [(((i + 1) * 33) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<SqifRfSpectroscopyTelemetryEntry> {
    (0..count)
        .map(|i| SqifRfSpectroscopyTelemetryEntry {
            sample_index: i as u32,
            sensitivity_ft: 18 + ((i as u32 % 20) * 2),
            dynamic_range_db: 115 + ((i as u32 % 15) * 2),
            transfer_voltage_uv: 500 + ((i as u32 % 25) * 25),
            noise_temp_mk: 120 + ((i as u32 % 10) * 25),
            signal_frequency_mhz: 2_600 + ((i as u32 % 20) * 120),
            intermodulation_suppression_cb: 780 + (i as u16 % 40),
            linearity_score_permille: 980 + (i as u16 % 15),
        })
        .collect()
}

#[test]
fn integration_stage158_sqif_receiver_lifecycle() {
    let master_node = make_test_sqif_node(0x18);
    let target_node = make_test_sqif_node(0x28);

    let seed_key = [0x7Cu8; 32];
    let engine = SuperconductingSqifEngine::new(&seed_key);

    let profiles = [
        PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
        PROFILE_HIGH_TC_YBCO_BIEXPONENTIAL_SQIF,
        PROFILE_DIFFERENTIAL_BALANCED_RF_SQIF,
        PROFILE_SUB_KELVIN_WIDEBAND_E_FIELD_SQIF,
    ];

    let mut prev_root = [0x18u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(36);
        let readings = sample_telemetry_readings(36);

        let desc = engine
            .execute_full_sqif_receiver_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &readings,
                &master_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, SUPERCONDUCTING_SQIF_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_SQIF_STAGES);
        assert_eq!(desc.sqif_profile, profile);
        assert_eq!(desc.sqif_epoch, epoch);
        assert_eq!(desc.cell_count, 36);
        assert!(desc.cell_count >= MIN_SQIF_CELLS);
        assert!(desc.cell_count <= MAX_SQIF_CELLS);
        assert!(desc.sensitivity_ft >= MIN_SQIF_SENSITIVITY_FT);
        assert!(desc.sensitivity_ft <= MAX_SQIF_SENSITIVITY_FT);
        assert!(desc.dynamic_range_db >= MIN_DYNAMIC_RANGE_DB);
        assert!(desc.dynamic_range_db <= MAX_DYNAMIC_RANGE_DB);
        assert!(desc.rf_bandwidth_mhz >= MIN_RF_BANDWIDTH_MHZ);
        assert!(desc.rf_bandwidth_mhz <= MAX_RF_BANDWIDTH_MHZ);
        assert!(desc.transfer_voltage_uv >= MIN_TRANSFER_VOLTAGE_UV);
        assert!(desc.transfer_voltage_uv <= MAX_TRANSFER_VOLTAGE_UV);
        assert!(desc.operating_temp_mk >= MIN_SQIF_TEMP_MK);
        assert!(desc.operating_temp_mk <= MAX_SQIF_TEMP_MK);
        assert!(desc.noise_temp_mk >= MIN_NOISE_TEMP_MK);
        assert!(desc.noise_temp_mk <= MAX_NOISE_TEMP_MK);
        assert!(desc.execution_latency_ns <= MAX_SQIF_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), SUPERCONDUCTING_SQIF_WIRE_LEN);

        let parsed = SuperconductingSqifDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire parsing must succeed");
        assert_eq!(parsed, desc);

        prev_root = desc.latched_post_sqif_state_root;
    }
}

#[test]
fn integration_stage158_sqif_receiver_16_point_tamper_matrix() {
    let master_node = make_test_sqif_node(0x36);
    let target_node = make_test_sqif_node(0x46);

    let seed_key = [0x8Du8; 32];
    let engine = SuperconductingSqifEngine::new(&seed_key);

    let cals = sample_calibration_entries(24);
    let readings = sample_telemetry_readings(24);
    let prev_root = [0x55u8; 32];

    let desc = engine
        .execute_full_sqif_receiver_lifecycle(
            16,
            17,
            PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
            &cals,
            &readings,
            &master_node,
            &target_node,
            &prev_root,
        )
        .expect("Lifecycle should succeed");

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), 240);

    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 48, 112, 210];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x4B;
        let res = SuperconductingSqifDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must be detected and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage158_sqif_receiver_performance_and_edge_cases() {
    let node_a = make_test_sqif_node(0xEE);
    let node_b = make_test_sqif_node(0xFF);

    let seed_key = [0x9Cu8; 32];
    let engine = SuperconductingSqifEngine::new(&seed_key);

    let cals = sample_calibration_entries(20);
    let readings = sample_telemetry_readings(20);
    let prev_root = [0x22u8; 32];

    // 1. Endpoint collision rejection
    let collision_err = engine.execute_full_sqif_receiver_lifecycle(
        1,
        2,
        PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
        &cals,
        &readings,
        &node_a,
        &node_a,
        &prev_root,
    );
    assert_eq!(
        collision_err,
        Err(SuperconductingSqifError::EndpointCollision(node_a.0))
    );

    // 2. Non-monotonic epoch rejection
    let epoch_err = engine.execute_full_sqif_receiver_lifecycle(
        8,
        8,
        PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
        &cals,
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        epoch_err,
        Err(SuperconductingSqifError::NonMonotonicEpoch {
            previous: 8,
            offered: 8
        })
    );

    // 3. Unknown profile rejection
    let profile_err = engine.execute_full_sqif_receiver_lifecycle(
        1, 2, 99, &cals, &readings, &node_a, &node_b, &prev_root,
    );
    assert_eq!(
        profile_err,
        Err(SuperconductingSqifError::UnknownProfile(99))
    );

    // 4. Empty calibration entries
    let empty_cals_err = engine.execute_full_sqif_receiver_lifecycle(
        1,
        2,
        PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
        &[],
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_cals_err,
        Err(SuperconductingSqifError::EmptyCalibrationEntries)
    );

    // 5. Empty telemetry readings
    let empty_readings_err = engine.execute_full_sqif_receiver_lifecycle(
        1,
        2,
        PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
        &cals,
        &[],
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_readings_err,
        Err(SuperconductingSqifError::EmptyTelemetryEntries)
    );

    // 6. Direct step 3 latency budget exceeded verification
    let merkle_root = engine
        .execute_step1_calibrate_sqif_distribution(PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY, &cals)
        .expect("step 1 ok");
    let (telemetry_digest, sens, dr, rf_bw, v, op_temp, noise_temp) = engine
        .execute_step2_measure_rf_spectroscopy(&readings)
        .expect("step 2 ok");

    let simulated_past = Instant::now() - std::time::Duration::from_millis(15);
    let latency_err = engine.execute_step3_verify_sqif_mesh_state_and_latch(
        1,
        2,
        PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
        sens,
        dr,
        rf_bw,
        v,
        op_temp,
        noise_temp,
        cals.len() as u32,
        &node_a,
        &node_b,
        &merkle_root,
        &telemetry_digest,
        &prev_root,
        simulated_past,
    );
    assert!(matches!(
        latency_err,
        Err(SuperconductingSqifError::LatencyBudgetExceeded { .. })
    ));

    // 7. Merkle tree determinism with empty list
    let empty_root = SuperconductingSqifEngine::compute_sqif_cells_merkle_root(&[]);
    assert_eq!(empty_root, [0u8; 32]);

    // 8. Single leaf Merkle tree
    let single_cal = sample_calibration_entries(1);
    let single_root = SuperconductingSqifEngine::compute_sqif_cells_merkle_root(&single_cal);
    let mut expected_leaf = [0u8; 48];
    expected_leaf[0..4].copy_from_slice(&single_cal[0].cell_index.to_le_bytes());
    expected_leaf[4..8].copy_from_slice(&single_cal[0].loop_area_um2.to_le_bytes());
    expected_leaf[8..12].copy_from_slice(&single_cal[0].critical_current_ua.to_le_bytes());
    expected_leaf[12..16].copy_from_slice(&single_cal[0].loop_inductance_ph.to_le_bytes());
    expected_leaf[16..48].copy_from_slice(&single_cal[0].calibration_digest);
    assert_eq!(single_root, blake3_hash(&expected_leaf));
}
