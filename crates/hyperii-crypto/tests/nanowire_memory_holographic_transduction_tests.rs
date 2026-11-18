#![forbid(unsafe_code)]
//! # Stage 241: Superconducting Nanowire Quantum Memory Multiplexed Spatial-Comb Holographic Transduction Engine Integration Tests
//!
//! Normative References:
//! - ADR-001/004/011/302/304/338/381/472, Stage 241
//! - CONF-223 Attestation Gate

use hyperii_crypto::nanowire_memory_holographic_transduction::{
    make_test_snmt_node, SnmtDescriptor, SnmtHolographicTelemetryEntry,
    SnmtMemoryModeCalibrationEntry, SnmtTransductionEngine, SnmtTransductionError,
    FLAG_ALL_SNMT_STAGES, MAX_SNMT_LATENCY_NS, PROFILE_CRYOGENIC_NANOWIRE_HOLOGRAPHIC_COMB_STORAGE,
    PROFILE_HIGH_BANDWIDTH_ATOMIC_ENSEMBLE_SPATIAL_MEMORY,
    PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION,
    PROFILE_SUB_KELVIN_MULTI_QUBIT_HOLOGRAPHIC_BUFFER, SNMT_HOLOGRAPHIC_ENGINE_MAGIC,
    SNMT_HOLOGRAPHIC_ENGINE_VERSION, SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN,
};

fn sample_calibration(count: usize) -> Vec<SnmtMemoryModeCalibrationEntry> {
    (0..count)
        .map(|i| SnmtMemoryModeCalibrationEntry {
            mode_id: i as u32 + 1,
            optical_wavelength_nm: 1530 + ((i % 16) as u32) * 2,
            control_beam_rabi_freq_mhz: 20 + ((i % 8) as u32) * 2,
            spatial_grating_pitch_nm: 400 + ((i % 12) as u32) * 10,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SnmtHolographicTelemetryEntry> {
    (0..count)
        .map(|i| SnmtHolographicTelemetryEntry {
            mode_id: i as u32 + 1,
            storage_fidelity_permille: 975 + ((i % 10) as u32) * 2,
            diffraction_efficiency_permille: 880 + ((i % 8) as u32) * 5,
            spin_wave_coherence_us: 10_000 + ((i % 6) as u32) * 1000,
        })
        .collect()
}

#[test]
fn test_stage241_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION,
        PROFILE_CRYOGENIC_NANOWIRE_HOLOGRAPHIC_COMB_STORAGE,
        PROFILE_HIGH_BANDWIDTH_ATOMIC_ENSEMBLE_SPATIAL_MEMORY,
        PROFILE_SUB_KELVIN_MULTI_QUBIT_HOLOGRAPHIC_BUFFER,
    ];

    let auth_key = [0x6Bu8; 32];
    let tx_master = make_test_snmt_node(0x41);
    let rx_target = make_test_snmt_node(0x42);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnmtTransductionEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_snmt_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, SNMT_HOLOGRAPHIC_ENGINE_MAGIC);
        assert_eq!(desc.version, SNMT_HOLOGRAPHIC_ENGINE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNMT_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_memory_modes_count, 8);
        assert!(desc.mean_storage_fidelity_permille >= 800);
        assert!(desc.mean_holographic_diffraction_efficiency_permille >= 700);
        assert!(desc.mean_spin_wave_coherence_us >= 10);
        assert!(desc.mean_spatial_comb_modes >= 1);
        assert!(desc.mean_transduction_bandwidth_mhz >= 10);
        assert!(desc.mean_readout_contrast_permille >= 750);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_SNMT_LATENCY_NS);

        assert_eq!(wire.len(), SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN);

        let decoded =
            SnmtDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(decoded.profile_id, desc.profile_id);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}

#[test]
fn test_stage241_tamper_rejection_matrix() {
    let auth_key = [0x53u8; 32];
    let tx_master = make_test_snmt_node(0x51);
    let rx_target = make_test_snmt_node(0x52);

    let mut engine = SnmtTransductionEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let (_desc, wire) = engine
        .execute_full_snmt_lifecycle(
            PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION,
            &calibration,
            &telemetry,
            1,
            &tx_master,
            &rx_target,
        )
        .expect("Lifecycle execution failed");

    // 16-point tamper rejection matrix across various offsets
    let offsets = [
        0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 112, 144, 176, 208, 239,
    ];

    for &offset in &offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x3C;
        let result = SnmtDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {}",
            offset
        );
    }
}

#[test]
fn test_stage241_monotonic_epoch_and_edge_cases() {
    let auth_key = [0x44u8; 32];
    let tx_master = make_test_snmt_node(0x61);
    let rx_target = make_test_snmt_node(0x62);

    let mut engine = SnmtTransductionEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch check (10 -> 10 should fail)
    let res_equal = engine.execute_full_snmt_lifecycle(
        PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_equal,
        Err(SnmtTransductionError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Non-monotonic epoch check (10 -> 9 should fail)
    let res_lesser = engine.execute_full_snmt_lifecycle(
        PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION,
        &calibration,
        &telemetry,
        9,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_lesser,
        Err(SnmtTransductionError::NonMonotonicEpoch {
            current: 10,
            next: 9
        })
    ));

    // Endpoint collision check
    let res_collision = engine.execute_full_snmt_lifecycle(
        PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION,
        &calibration,
        &telemetry,
        11,
        &tx_master,
        &tx_master,
    );
    assert!(matches!(
        res_collision,
        Err(SnmtTransductionError::EndpointIdentityCollision)
    ));
}
