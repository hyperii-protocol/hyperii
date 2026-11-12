#![forbid(unsafe_code)]
//! Integration tests for Stage 155: Quantum Rare-Earth Ion (Er³⁺/Yb³⁺:YSO) Optical Quantum Frequency Converter & Long-Lived Nuclear Spin Memory Engine.

use hyperii_crypto::{
    blake3_hash, make_test_rei_node, IonSpectroscopyTelemetryEntry, RareEarthIonCalibrationEntry,
    RareEarthIonConverterDescriptor, RareEarthIonConverterEngine, RareEarthIonConverterError,
    FLAG_ALL_ION_CONVERTER_STAGES, MAX_HOMOGENEOUS_LINEWIDTH_KHZ, MAX_ION_CONVERTER_LATENCY_NS,
    MAX_ION_CRYSTAL_SITES, MAX_ION_WAVELENGTH_PM, MAX_MAGNETIC_BIAS_MT, MAX_NUCLEAR_SPIN_T2_MS,
    MAX_REI_CONVERSION_EFFICIENCY_PERMILLE, MAX_STORAGE_FIDELITY_PERMILLE,
    MIN_HOMOGENEOUS_LINEWIDTH_KHZ, MIN_ION_CRYSTAL_SITES, MIN_ION_WAVELENGTH_PM,
    MIN_MAGNETIC_BIAS_MT, MIN_NUCLEAR_SPIN_T2_MS, MIN_REI_CONVERSION_EFFICIENCY_PERMILLE,
    MIN_STORAGE_FIDELITY_PERMILLE, PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
    PROFILE_EUROPIUM_YSO_ZEFOZ_LONG_LIVED, PROFILE_PRASEODYMIUM_YSO_SPECTRAL_HOLE_BURNING,
    PROFILE_YTTERBIUM_YSO_HYPERFINE_MEMORY, RARE_EARTH_ION_CONVERTER_MAGIC,
    RARE_EARTH_ION_CONVERTER_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<RareEarthIonCalibrationEntry> {
    (0..count)
        .map(|i| RareEarthIonCalibrationEntry {
            channel_index: i as u32,
            optical_wavelength_pm: 1_536_000 + ((i as u32 % 25) * 100),
            homogeneous_linewidth_khz: 10 + ((i as u32 % 15) * 2),
            magnetic_bias_mt: 350 + ((i as u32 % 20) * 15),
            absorption_depth_cod: 200 + ((i as u32 % 10) * 20),
            calibration_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<IonSpectroscopyTelemetryEntry> {
    (0..count)
        .map(|i| IonSpectroscopyTelemetryEntry {
            sample_index: i as u32,
            nuclear_spin_t2_ms: 12_000 + ((i as u32 % 30) * 500),
            conversion_efficiency_permille: 880 + (i as u32 % 10),
            storage_fidelity_permille: 985 + (i as u32 % 5),
            readout_snr_cb: 420 + (i as u16 % 40),
            hole_burning_contrast_permille: 910 + (i as u16 % 30),
        })
        .collect()
}

#[test]
fn integration_stage155_rare_earth_ion_converter_lifecycle() {
    let crystal_node = make_test_rei_node(0x15);
    let target_node = make_test_rei_node(0x25);

    let seed_key = [0x7Bu8; 32];
    let engine = RareEarthIonConverterEngine::new(&seed_key);

    let profiles = [
        PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
        PROFILE_YTTERBIUM_YSO_HYPERFINE_MEMORY,
        PROFILE_EUROPIUM_YSO_ZEFOZ_LONG_LIVED,
        PROFILE_PRASEODYMIUM_YSO_SPECTRAL_HOLE_BURNING,
    ];

    let mut prev_root = [0x15u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(32);
        let readings = sample_telemetry_readings(32);

        let desc = engine
            .execute_full_ion_converter_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &readings,
                &crystal_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, RARE_EARTH_ION_CONVERTER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_ION_CONVERTER_STAGES);
        assert_eq!(desc.ion_profile, profile);
        assert_eq!(desc.ion_epoch, epoch);
        assert_eq!(desc.site_count, 32);
        assert!(desc.site_count >= MIN_ION_CRYSTAL_SITES);
        assert!(desc.site_count <= MAX_ION_CRYSTAL_SITES);
        assert!(desc.optical_wavelength_pm >= MIN_ION_WAVELENGTH_PM);
        assert!(desc.optical_wavelength_pm <= MAX_ION_WAVELENGTH_PM);
        assert!(desc.homogeneous_linewidth_khz >= MIN_HOMOGENEOUS_LINEWIDTH_KHZ);
        assert!(desc.homogeneous_linewidth_khz <= MAX_HOMOGENEOUS_LINEWIDTH_KHZ);
        assert!(desc.nuclear_spin_t2_ms >= MIN_NUCLEAR_SPIN_T2_MS);
        assert!(desc.nuclear_spin_t2_ms <= MAX_NUCLEAR_SPIN_T2_MS);
        assert!(desc.conversion_efficiency_permille >= MIN_REI_CONVERSION_EFFICIENCY_PERMILLE);
        assert!(desc.conversion_efficiency_permille <= MAX_REI_CONVERSION_EFFICIENCY_PERMILLE);
        assert!(desc.storage_fidelity_permille >= MIN_STORAGE_FIDELITY_PERMILLE);
        assert!(desc.storage_fidelity_permille <= MAX_STORAGE_FIDELITY_PERMILLE);
        assert!(desc.magnetic_bias_mt >= MIN_MAGNETIC_BIAS_MT);
        assert!(desc.magnetic_bias_mt <= MAX_MAGNETIC_BIAS_MT);
        assert!(desc.execution_latency_ns <= MAX_ION_CONVERTER_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), RARE_EARTH_ION_CONVERTER_WIRE_LEN);

        let parsed = RareEarthIonConverterDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire parsing must succeed");
        assert_eq!(parsed, desc);

        prev_root = desc.latched_post_converter_state_root;
    }
}

#[test]
fn integration_stage155_rare_earth_ion_converter_16_point_tamper_matrix() {
    let crystal_node = make_test_rei_node(0x31);
    let target_node = make_test_rei_node(0x41);

    let seed_key = [0x8Cu8; 32];
    let engine = RareEarthIonConverterEngine::new(&seed_key);

    let cals = sample_calibration_entries(24);
    let readings = sample_telemetry_readings(24);
    let prev_root = [0x55u8; 32];

    let desc = engine
        .execute_full_ion_converter_lifecycle(
            10,
            11,
            PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
            &cals,
            &readings,
            &crystal_node,
            &target_node,
            &prev_root,
        )
        .expect("Lifecycle should succeed");

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), 240);

    let tamper_offsets = [0, 2, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 40, 80, 150, 215];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = RareEarthIonConverterDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must be detected and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage155_rare_earth_ion_converter_performance_and_edge_cases() {
    let node_a = make_test_rei_node(0xAA);
    let node_b = make_test_rei_node(0xBB);

    let seed_key = [0x9Du8; 32];
    let engine = RareEarthIonConverterEngine::new(&seed_key);

    let cals = sample_calibration_entries(20);
    let readings = sample_telemetry_readings(20);
    let prev_root = [0x11u8; 32];

    // 1. Endpoint collision rejection
    let collision_err = engine.execute_full_ion_converter_lifecycle(
        1,
        2,
        PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
        &cals,
        &readings,
        &node_a,
        &node_a,
        &prev_root,
    );
    assert_eq!(
        collision_err,
        Err(RareEarthIonConverterError::EndpointCollision(node_a.0))
    );

    // 2. Non-monotonic epoch rejection
    let epoch_err = engine.execute_full_ion_converter_lifecycle(
        5,
        5,
        PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
        &cals,
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        epoch_err,
        Err(RareEarthIonConverterError::NonMonotonicEpoch {
            previous: 5,
            offered: 5
        })
    );

    // 3. Unknown profile rejection
    let profile_err = engine.execute_full_ion_converter_lifecycle(
        1, 2, 99, &cals, &readings, &node_a, &node_b, &prev_root,
    );
    assert_eq!(
        profile_err,
        Err(RareEarthIonConverterError::UnknownProfile(99))
    );

    // 4. Empty calibration entries
    let empty_cals_err = engine.execute_full_ion_converter_lifecycle(
        1,
        2,
        PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
        &[],
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_cals_err,
        Err(RareEarthIonConverterError::EmptyCalibrationEntries)
    );

    // 5. Empty telemetry readings
    let empty_readings_err = engine.execute_full_ion_converter_lifecycle(
        1,
        2,
        PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
        &cals,
        &[],
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_readings_err,
        Err(RareEarthIonConverterError::EmptyTelemetryEntries)
    );

    // 6. Direct step 3 latency budget exceeded verification
    let (merkle_root, wavelength, linewidth, bias) = engine
        .execute_step1_calibrate_crystal_absorption_and_zefoz(
            PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
            &cals,
        )
        .expect("step 1 ok");
    let (telemetry_digest, t2, eff, fidelity) = engine
        .execute_step2_resolve_afc_storage_and_conversion(&readings)
        .expect("step 2 ok");

    let simulated_past = Instant::now() - std::time::Duration::from_millis(15);
    let latency_err = engine.execute_step3_verify_ion_converter_mesh_state_and_latch(
        1,
        2,
        PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
        wavelength,
        linewidth,
        t2,
        eff,
        fidelity,
        bias,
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
        Err(RareEarthIonConverterError::LatencyBudgetExceeded { .. })
    ));

    // 7. Merkle tree determinism with empty list
    let empty_root = RareEarthIonConverterEngine::compute_crystal_channels_merkle_root(&[]);
    assert_eq!(empty_root, [0u8; 32]);

    // 8. Single leaf Merkle tree
    let single_cal = sample_calibration_entries(1);
    let single_root =
        RareEarthIonConverterEngine::compute_crystal_channels_merkle_root(&single_cal);
    let mut expected_leaf = [0u8; 48];
    expected_leaf[0..4].copy_from_slice(&single_cal[0].channel_index.to_le_bytes());
    expected_leaf[4..8].copy_from_slice(&single_cal[0].optical_wavelength_pm.to_le_bytes());
    expected_leaf[8..12].copy_from_slice(&single_cal[0].homogeneous_linewidth_khz.to_le_bytes());
    expected_leaf[12..16].copy_from_slice(&single_cal[0].magnetic_bias_mt.to_le_bytes());
    expected_leaf[16..48].copy_from_slice(&single_cal[0].calibration_digest);
    assert_eq!(single_root, blake3_hash(&expected_leaf));
}
