#![forbid(unsafe_code)]
//! Integration tests for Stage 161: Cavity Optomechanical Squeezed Phonon & Quantum Acoustic State Synthesizer Engine.

use hyperii_crypto::{
    make_test_acoustic_node, AcousticModeCalibrationEntry, PhononTelemetryEntry,
    QuantumAcousticSynthesizerDescriptor, QuantumAcousticSynthesizerEngine,
    QuantumAcousticSynthesizerError, FLAG_ALL_ACOUSTIC_STAGES, MAX_ACOUSTIC_LATENCY_NS,
    MAX_ACOUSTIC_MODES, MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE, MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI,
    MAX_OPTOMECHANICAL_COUPLING_G0_KHZ, MAX_PHONON_FREQUENCY_MHZ, MAX_PHONON_SQUEEZING_CB,
    MAX_SIDEBAND_COOLING_FACTOR, MIN_ACOUSTIC_MODES, MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE,
    MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI, MIN_OPTOMECHANICAL_COUPLING_G0_KHZ,
    MIN_PHONON_FREQUENCY_MHZ, MIN_PHONON_SQUEEZING_CB, MIN_SIDEBAND_COOLING_FACTOR,
    PROFILE_BULK_ACOUSTIC_WAVE_HBAR_SYNTHESIZER, PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
    PROFILE_PHONONIC_CRYSTAL_NANOBEAM_CAT_STATE, PROFILE_SURFACE_ACOUSTIC_WAVE_PHONON_BUS,
    QUANTUM_ACOUSTIC_SYNTHESIZER_MAGIC, QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN,
};

fn sample_calibrations(count: usize) -> Vec<AcousticModeCalibrationEntry> {
    (0..count)
        .map(|i| AcousticModeCalibrationEntry {
            mode_index: i as u32,
            phonon_frequency_mhz: 2_400 + ((i as u32 % 30) * 10),
            coupling_g0_khz: 120 + ((i as u32 % 20) * 5),
            mechanical_damping_hz: 50 + ((i as u32 % 10) * 2),
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<PhononTelemetryEntry> {
    (0..count)
        .map(|i| PhononTelemetryEntry {
            mode_index: i as u32,
            phonon_squeezing_cb: 100 + ((i as u32 % 15) * 4),
            thermal_occupancy_milli: 12 + ((i as u32 % 10) * 2),
            sideband_cooling_factor: 1_200 + ((i as u32 % 25) * 50),
            state_fidelity_permille: 940 + ((i as u32 % 10) * 5),
        })
        .collect()
}

#[test]
fn integration_stage161_acoustic_lifecycle() {
    let source_node = make_test_acoustic_node(0x11);
    let target_node = make_test_acoustic_node(0x22);

    let seed_key = [0x5Bu8; 32];
    let engine = QuantumAcousticSynthesizerEngine::new(&seed_key);

    let profiles = [
        PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
        PROFILE_PHONONIC_CRYSTAL_NANOBEAM_CAT_STATE,
        PROFILE_BULK_ACOUSTIC_WAVE_HBAR_SYNTHESIZER,
        PROFILE_SURFACE_ACOUSTIC_WAVE_PHONON_BUS,
    ];

    let mut prev_root = [0xAAu8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibrations(64);
        let readings = sample_telemetry(64);

        let desc = engine
            .execute_full_acoustic_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &readings,
                &source_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, QUANTUM_ACOUSTIC_SYNTHESIZER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_ACOUSTIC_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.acoustic_modes, 64);
        assert!(desc.phonon_frequency_mhz >= MIN_PHONON_FREQUENCY_MHZ);
        assert!(desc.phonon_frequency_mhz <= MAX_PHONON_FREQUENCY_MHZ);
        assert!(desc.phonon_squeezing_cb >= MIN_PHONON_SQUEEZING_CB);
        assert!(desc.phonon_squeezing_cb <= MAX_PHONON_SQUEEZING_CB);
        assert!(desc.thermal_phonon_occupancy_milli >= MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI);
        assert!(desc.thermal_phonon_occupancy_milli <= MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI);
        assert!(desc.optomechanical_coupling_g0_khz >= MIN_OPTOMECHANICAL_COUPLING_G0_KHZ);
        assert!(desc.optomechanical_coupling_g0_khz <= MAX_OPTOMECHANICAL_COUPLING_G0_KHZ);
        assert!(desc.sideband_cooling_factor >= MIN_SIDEBAND_COOLING_FACTOR);
        assert!(desc.sideband_cooling_factor <= MAX_SIDEBAND_COOLING_FACTOR);
        assert!(desc.state_fidelity_permille >= MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE);
        assert!(desc.state_fidelity_permille <= MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE);
        assert!(desc.execution_latency_ns <= MAX_ACOUSTIC_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN);

        let parsed = QuantumAcousticSynthesizerDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire deserialization must succeed");
        assert_eq!(parsed, desc);

        prev_root = desc.latched_post_acoustic_state_root;
    }
}

#[test]
fn integration_stage161_acoustic_16_point_tamper_matrix() {
    let source_node = make_test_acoustic_node(0x33);
    let target_node = make_test_acoustic_node(0x44);

    let seed_key = [0x6Cu8; 32];
    let engine = QuantumAcousticSynthesizerEngine::new(&seed_key);

    let cals = sample_calibrations(32);
    let readings = sample_telemetry(32);

    let desc = engine
        .execute_full_acoustic_lifecycle(
            10,
            11,
            PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
            &cals,
            &readings,
            &source_node,
            &target_node,
            &[0x55u8; 32],
        )
        .expect("Base lifecycle execution should succeed");

    let canonical_wire = desc.to_bytes();

    // 16 distinct tamper offsets across canonical 240-byte wire representation
    let tamper_offsets: [usize; 16] = [
        0,   // magic byte 0
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // acoustic_modes
        16,  // phonon_frequency_mhz
        20,  // phonon_squeezing_cb
        24,  // thermal_phonon_occupancy_milli
        28,  // optomechanical_coupling_g0_khz
        32,  // sideband_cooling_factor
        36,  // state_fidelity_permille
        48,  // tx_master_hgei
        80,  // rx_target_hgei
        112, // acoustic_modes_merkle_root
        176, // latched_post_acoustic_state_root
    ];

    for &offset in &tamper_offsets {
        let mut tampered = canonical_wire;
        tampered[offset] ^= 0xFF;

        let result = QuantumAcousticSynthesizerDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            result.is_err(),
            "Tampering at wire byte offset {} must be rejected, but succeeded",
            offset
        );
    }

    // Tampering MAC itself must also be rejected
    let mut tampered_mac = canonical_wire;
    tampered_mac[220] ^= 0x55;
    assert_eq!(
        QuantumAcousticSynthesizerDescriptor::from_bytes(&tampered_mac, engine.mac_key()),
        Err(QuantumAcousticSynthesizerError::MacVerificationFailed)
    );
}

#[test]
fn integration_stage161_acoustic_edge_cases_and_conformance() {
    let source_node = make_test_acoustic_node(0x77);
    let target_node = make_test_acoustic_node(0x88);

    let seed_key = [0x7Du8; 32];
    let engine = QuantumAcousticSynthesizerEngine::new(&seed_key);

    let cals = sample_calibrations(20);
    let readings = sample_telemetry(20);
    let prev_root = [0x99u8; 32];

    // Non-monotonic epoch check
    let res_epoch = engine.execute_full_acoustic_lifecycle(
        10,
        10,
        PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
        &cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        res_epoch,
        Err(QuantumAcousticSynthesizerError::NonMonotonicEpoch { .. })
    ));

    // Endpoint collision check
    let res_coll = engine.execute_full_acoustic_lifecycle(
        10,
        11,
        PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
        &cals,
        &readings,
        &source_node,
        &source_node,
        &prev_root,
    );
    assert!(matches!(
        res_coll,
        Err(QuantumAcousticSynthesizerError::EndpointCollision(_))
    ));

    // Mode count bounds check (< 16)
    assert_eq!(MIN_ACOUSTIC_MODES, 16);
    assert_eq!(MAX_ACOUSTIC_MODES, 4096);
    let small_cals = sample_calibrations(10);
    let res_small = engine.execute_full_acoustic_lifecycle(
        10,
        11,
        PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
        &small_cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        res_small,
        Err(QuantumAcousticSynthesizerError::InvalidModeCount { .. })
    ));

    // Invalid profile check
    let res_prof = engine.execute_full_acoustic_lifecycle(
        10,
        11,
        99,
        &cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        res_prof,
        Err(QuantumAcousticSynthesizerError::UnknownProfile(99))
    ));
}
