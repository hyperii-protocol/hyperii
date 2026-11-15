#![forbid(unsafe_code)]
//! # Stage 195 Integration Tests: Quantum Diamond Germanium-Vacancy (GeV) and Tin-Vacancy (SnV) Color Center Optical Spin-Photon Coherence Engine

use hyperii_crypto::gev_snv_color_center::{
    make_test_hgcv_node, HgcvColorCenterDescriptor, HgcvColorCenterEngine, HgcvColorCenterError,
    HgcvSpectroscopyCalibrationEntry, HgcvSpinCoherenceTelemetryEntry, FLAG_ALL_HGCV_STAGES,
    HGCV_COLOR_CENTER_MAGIC, HGCV_COLOR_CENTER_VERSION, HGCV_COLOR_CENTER_WIRE_LEN,
    MAX_HGCV_LATENCY_NS, PROFILE_DIAMOND_NANOPHOTONIC_CAVITY_SPIN_PHOTON_INTERFACE,
    PROFILE_GERMANIUM_VACANCY_OPTICAL_TRANSITION_COHERENCE,
    PROFILE_GROUP_IV_COLOR_CENTER_QUANTUM_REPEATER_NODE,
    PROFILE_TIN_VACANCY_MILLIKELVIN_SPIN_COHERENCE,
};

fn generate_test_calibrations(count: usize) -> Vec<HgcvSpectroscopyCalibrationEntry> {
    (0..count)
        .map(|i| HgcvSpectroscopyCalibrationEntry {
            emitter_index: i as u32,
            zero_phonon_line_linewidth_mhz: 25 + ((i % 20) as u32) * 5,
            debye_waller_factor_permille: 600 + ((i % 15) as u32) * 15,
            purcell_enhancement_factor: 10 + ((i % 25) as u32) * 2,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HgcvSpinCoherenceTelemetryEntry> {
    (0..count)
        .map(|i| HgcvSpinCoherenceTelemetryEntry {
            emitter_index: i as u32,
            spin_dephasing_time_t2_us: 150 + ((i % 30) as u32) * 25,
            spin_readout_fidelity_permille: 950 + ((i % 10) as u32) * 4,
            photon_indistinguishability_permille: 900 + ((i % 15) as u32) * 5,
        })
        .collect()
}

#[test]
fn integration_stage195_hgcv_color_center_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_GERMANIUM_VACANCY_OPTICAL_TRANSITION_COHERENCE,
        PROFILE_TIN_VACANCY_MILLIKELVIN_SPIN_COHERENCE,
        PROFILE_DIAMOND_NANOPHOTONIC_CAVITY_SPIN_PHOTON_INTERFACE,
        PROFILE_GROUP_IV_COLOR_CENTER_QUANTUM_REPEATER_NODE,
    ];

    let mut current_epoch = 100;
    let mut engine = HgcvColorCenterEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hgcv_node((0x10 + step_idx) as u8);
        let node_b = make_test_hgcv_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_hgcv_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), HGCV_COLOR_CENTER_WIRE_LEN);
        assert_eq!(desc.magic, HGCV_COLOR_CENTER_MAGIC);
        assert_eq!(desc.version, HGCV_COLOR_CENTER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HGCV_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_emitter_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HGCV_LATENCY_NS);

        let decoded = HgcvColorCenterDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage195_hgcv_color_center_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_hgcv_node(0x33);
    let node_b = make_test_hgcv_node(0x77);

    let mut engine = HgcvColorCenterEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_hgcv_lifecycle(
            PROFILE_GERMANIUM_VACANCY_OPTICAL_TRANSITION_COHERENCE,
            &calibrations,
            &telemetry,
            60,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        1,   // magic[1]
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // evaluated_emitter_count
        16,  // mean_zero_phonon_line_linewidth_mhz
        20,  // mean_debye_waller_factor_permille
        28,  // mean_spin_dephasing_time_t2_us
        40,  // execution_latency_ns
        48,  // tx_master_hgei[0]
        80,  // rx_target_hgei[0]
        112, // spectroscopy_calibration_merkle_root[0]
        144, // spin_coherence_telemetry_digest[0]
        208, // keyed_blake3_mac[0]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = wire;
        corrupted[offset] ^= 0x01;
        let res = HgcvColorCenterDescriptor::from_wire_bytes(&corrupted, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage195_hgcv_color_center_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HgcvColorCenterEngine::new(10).with_auth_key(auth_key);
    let node_a = make_test_hgcv_node(0x42);
    let node_b = make_test_hgcv_node(0x84);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Identical endpoint rejection
    let res = engine.execute_full_hgcv_lifecycle(
        PROFILE_TIN_VACANCY_MILLIKELVIN_SPIN_COHERENCE,
        &calibrations,
        &telemetry,
        15,
        &node_a,
        &node_a,
    );
    assert!(matches!(
        res,
        Err(HgcvColorCenterError::EndpointIdentityCollision)
    ));

    // Mismatched calibrations vs telemetry count
    let short_tele = generate_test_telemetry(4);
    let mut step_engine = HgcvColorCenterEngine::new(20);
    step_engine
        .step1_calibrate_spectroscopy(
            PROFILE_DIAMOND_NANOPHOTONIC_CAVITY_SPIN_PHOTON_INTERFACE,
            &calibrations,
        )
        .unwrap();
    let res = step_engine.step2_measure_spin_coherence(&short_tele);
    assert!(matches!(
        res,
        Err(HgcvColorCenterError::MismatchedEntryCount {
            cal_count: 8,
            tele_count: 4
        })
    ));

    // Non-monotonic epoch latching
    let mut mono_engine = HgcvColorCenterEngine::new(50);
    mono_engine
        .step1_calibrate_spectroscopy(
            PROFILE_GROUP_IV_COLOR_CENTER_QUANTUM_REPEATER_NODE,
            &calibrations,
        )
        .unwrap();
    mono_engine
        .step2_measure_spin_coherence(&telemetry)
        .unwrap();
    let res = mono_engine.step3_latch_hgcv_state(45, &node_a, &node_b);
    assert!(matches!(
        res,
        Err(HgcvColorCenterError::NonMonotonicEpoch {
            last_epoch: 50,
            proposed: 45
        })
    ));
}
