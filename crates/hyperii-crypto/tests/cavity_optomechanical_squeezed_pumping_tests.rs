#![forbid(unsafe_code)]
//! Integration tests for Stage 169: Cavity Optomechanical Squeezed State Pumping & Multimode Entanglement Interface Engine (`CONF-151`).

use hyperii_crypto::cavity_optomechanical_squeezed_pumping::{
    make_test_optomechanical_squeezed_node, CavityOptomechanicalError,
    CavityOptomechanicalModeCalibrationEntry, CavityOptomechanicalSqueezedPumpingDescriptor,
    CavityOptomechanicalSqueezedPumpingEngine, CavityOptomechanicalSqueezingTelemetryEntry,
    CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_MAGIC, CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN,
    FLAG_ALL_OPTOMECHANICAL_SQUEEZED_PUMPING_STAGES, MAX_CAVITY_OPTOMECHANICAL_COOPERATIVITY,
    MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ, MAX_CAVITY_OPTOMECHANICAL_MODES,
    MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB, MAX_CAVITY_OPTOMECHANICAL_TEMP_MK,
    MAX_OPTICAL_PUMP_FREQ_GHZ, MAX_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE,
    MAX_OPTOMECHANICAL_PUMPING_LATENCY_NS, MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY,
    MIN_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ, MIN_CAVITY_OPTOMECHANICAL_MODES,
    MIN_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB, MIN_CAVITY_OPTOMECHANICAL_TEMP_MK,
    MIN_OPTICAL_PUMP_FREQ_GHZ, MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE,
    PROFILE_ALUMINUM_NITRIDE_PIEZO_OPTOMECHANICAL_CIRCUIT,
    PROFILE_CRYOGENIC_QUARTZ_BULK_ACOUSTIC_WAVE_BAW,
    PROFILE_PHONONIC_CRYSTAL_NANOBEAM_OPTOMECHANICS,
    PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
};

fn generate_calibrations(count: usize) -> Vec<CavityOptomechanicalModeCalibrationEntry> {
    (0..count)
        .map(|i| CavityOptomechanicalModeCalibrationEntry {
            mode_index: i as u32,
            pump_frequency_ghz: 193_400 + ((i as u32 % 25) * 40),
            mechanical_resonance_mhz: 65 + ((i as u32 % 10) * 10),
            optomechanical_coupling_g0_khz: 950 + ((i as u32 % 20) * 15),
        })
        .collect()
}

fn generate_telemetry(count: usize) -> Vec<CavityOptomechanicalSqueezingTelemetryEntry> {
    (0..count)
        .map(|i| CavityOptomechanicalSqueezingTelemetryEntry {
            mode_index: i as u32,
            cooperativity_c: 250 + ((i as u32 % 30) * 10),
            squeezing_level_centidb: 1_250 + ((i as u32 % 20) * 20),
            operating_temp_mk: 25 + (i as u32 % 15),
            entanglement_fidelity_permille: 970 + (i as u32 % 15),
        })
        .collect()
}

#[test]
fn integration_stage169_optomechanical_lifecycle() {
    let seed = [0x8Eu8; 32];
    let engine = CavityOptomechanicalSqueezedPumpingEngine::new(&seed);
    let tx = make_test_optomechanical_squeezed_node(0x13);
    let rx = make_test_optomechanical_squeezed_node(0x24);
    let prev_root = [0x57u8; 32];

    let profiles = [
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        PROFILE_PHONONIC_CRYSTAL_NANOBEAM_OPTOMECHANICS,
        PROFILE_CRYOGENIC_QUARTZ_BULK_ACOUSTIC_WAVE_BAW,
        PROFILE_ALUMINUM_NITRIDE_PIEZO_OPTOMECHANICAL_CIRCUIT,
    ];

    for (idx, &profile) in profiles.iter().enumerate() {
        let epoch = idx as u32 + 1;
        let cals = generate_calibrations(32);
        let telem = generate_telemetry(32);

        let desc = engine
            .execute_full_optomechanical_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &telem,
                &tx,
                &rx,
                &prev_root,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.flags, FLAG_ALL_OPTOMECHANICAL_SQUEEZED_PUMPING_STAGES);
        assert_eq!(desc.mode_count, 32);
        assert!(desc.execution_latency_ns <= MAX_OPTOMECHANICAL_PUMPING_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN);

        let decoded =
            CavityOptomechanicalSqueezedPumpingDescriptor::from_bytes(&wire, engine.mac_key())
                .expect("Wire decoding must succeed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn integration_stage169_optomechanical_16_point_tamper_matrix() {
    let seed = [0x8Fu8; 32];
    let engine = CavityOptomechanicalSqueezedPumpingEngine::new(&seed);
    let tx = make_test_optomechanical_squeezed_node(0x35);
    let rx = make_test_optomechanical_squeezed_node(0x46);
    let prev_root = [0x79u8; 32];

    let cals = generate_calibrations(16);
    let telem = generate_telemetry(16);

    let desc = engine
        .execute_full_optomechanical_lifecycle(
            0,
            1,
            PROFILE_PHONONIC_CRYSTAL_NANOBEAM_OPTOMECHANICS,
            &cals,
            &telem,
            &tx,
            &rx,
            &prev_root,
        )
        .expect("Lifecycle execution must succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile ID
        8,   // Epoch
        12,  // Mode count
        16,  // Pump frequency
        20,  // Coupling rate
        24,  // Cooperativity
        28,  // Squeezing level
        32,  // Operating temp
        36,  // Entanglement fidelity
        40,  // Execution latency
        48,  // Tx master identity
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let res =
            CavityOptomechanicalSqueezedPumpingDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must trigger authentication error",
            offset
        );
    }
}

#[test]
fn integration_stage169_optomechanical_edge_cases_and_conformance() {
    let seed = [0x90u8; 32];
    let engine = CavityOptomechanicalSqueezedPumpingEngine::new(&seed);
    let tx = make_test_optomechanical_squeezed_node(0x57);
    let rx = make_test_optomechanical_squeezed_node(0x68);
    let prev_root = [0x9Bu8; 32];

    let cals = generate_calibrations(8);
    let telem = generate_telemetry(8);

    // 1. Non-monotonic epoch rejection
    let res_epoch = engine.execute_full_optomechanical_lifecycle(
        5,
        5,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &cals,
        &telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_epoch,
        Err(CavityOptomechanicalError::NonMonotonicEpoch { .. })
    ));

    // 2. Endpoint collision rejection
    let res_collision = engine.execute_full_optomechanical_lifecycle(
        0,
        1,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &cals,
        &telem,
        &tx,
        &tx,
        &prev_root,
    );
    assert!(matches!(
        res_collision,
        Err(CavityOptomechanicalError::EndpointCollision(_))
    ));

    // 3. Empty calibrations rejection
    let res_empty_cals = engine.execute_full_optomechanical_lifecycle(
        0,
        1,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &[],
        &telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_empty_cals,
        Err(CavityOptomechanicalError::EmptyCalibrationEntries)
    ));

    // 4. Empty telemetry rejection
    let res_empty_telem = engine.execute_full_optomechanical_lifecycle(
        0,
        1,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &cals,
        &[],
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_empty_telem,
        Err(CavityOptomechanicalError::EmptyTelemetryEntries)
    ));

    // 5. Invalid cooperativity bounds rejection
    let mut invalid_telem = telem.clone();
    invalid_telem[0].cooperativity_c = MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY - 1;
    let res_coop = engine.execute_full_optomechanical_lifecycle(
        0,
        1,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &cals,
        &invalid_telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_coop,
        Err(CavityOptomechanicalError::InvalidCooperativity { .. })
    ));

    // 6. Invalid squeezing bounds rejection
    let mut invalid_sq = telem.clone();
    invalid_sq[0].squeezing_level_centidb = MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB + 1;
    let res_sq = engine.execute_full_optomechanical_lifecycle(
        0,
        1,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &cals,
        &invalid_sq,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_sq,
        Err(CavityOptomechanicalError::InvalidSqueezingLevel { .. })
    ));

    // 7. Invalid fidelity bounds rejection
    let mut invalid_fid = telem.clone();
    invalid_fid[0].entanglement_fidelity_permille =
        MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE - 1;
    let res_fid = engine.execute_full_optomechanical_lifecycle(
        0,
        1,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &cals,
        &invalid_fid,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_fid,
        Err(CavityOptomechanicalError::InvalidEntanglementFidelity { .. })
    ));

    // 8. Invalid coupling rate bounds rejection
    let mut invalid_cals = cals.clone();
    invalid_cals[0].optomechanical_coupling_g0_khz = MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ + 1;
    let res_coupling = engine.execute_full_optomechanical_lifecycle(
        0,
        1,
        PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
        &invalid_cals,
        &telem,
        &tx,
        &rx,
        &prev_root,
    );
    assert!(matches!(
        res_coupling,
        Err(CavityOptomechanicalError::InvalidCouplingRate { .. })
    ));

    // 9. Conformance bounds assertions for valid descriptor
    let valid_desc = engine
        .execute_full_optomechanical_lifecycle(
            0,
            1,
            PROFILE_ALUMINUM_NITRIDE_PIEZO_OPTOMECHANICAL_CIRCUIT,
            &cals,
            &telem,
            &tx,
            &rx,
            &prev_root,
        )
        .expect("Valid descriptor must succeed");

    assert!(valid_desc.mode_count >= MIN_CAVITY_OPTOMECHANICAL_MODES);
    assert!(valid_desc.mode_count <= MAX_CAVITY_OPTOMECHANICAL_MODES);
    assert!(valid_desc.pump_frequency_ghz >= MIN_OPTICAL_PUMP_FREQ_GHZ);
    assert!(valid_desc.pump_frequency_ghz <= MAX_OPTICAL_PUMP_FREQ_GHZ);
    assert!(valid_desc.optomechanical_coupling_g0_khz >= MIN_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ);
    assert!(valid_desc.optomechanical_coupling_g0_khz <= MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ);
    assert!(valid_desc.cooperativity_c >= MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY);
    assert!(valid_desc.cooperativity_c <= MAX_CAVITY_OPTOMECHANICAL_COOPERATIVITY);
    assert!(valid_desc.squeezing_level_centidb >= MIN_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB);
    assert!(valid_desc.squeezing_level_centidb <= MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB);
    assert!(valid_desc.operating_temp_mk >= MIN_CAVITY_OPTOMECHANICAL_TEMP_MK);
    assert!(valid_desc.operating_temp_mk <= MAX_CAVITY_OPTOMECHANICAL_TEMP_MK);
    assert!(
        valid_desc.entanglement_fidelity_permille
            >= MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE
    );
    assert!(
        valid_desc.entanglement_fidelity_permille
            <= MAX_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE
    );
}
