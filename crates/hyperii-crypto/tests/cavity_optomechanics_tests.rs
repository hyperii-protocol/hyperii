#![forbid(unsafe_code)]
//! Integration tests for Stage 141: Cavity Optomechanical Phonon-Photon Transduction & Quantum Transceiver Engine.

use hyperii_crypto::cavity_optomechanics::{
    CavityOptomechanicsDescriptor, CavityOptomechanicsEngine, CavityOptomechanicsError,
    PhononTransductionTelemetryEntry, SidebandCoolingSampleEntry, CAVITY_OPTOMECHANICS_MAGIC,
    CAVITY_OPTOMECHANICS_WIRE_LEN, MAX_OPTOMECHANICS_LATENCY_NS, MIN_OPTOMECHANICAL_SAMPLES,
    PROFILE_MEMBRANE_IN_THE_MIDDLE, PROFILE_PIEZOELECTRIC_ALN_NANOBEAM,
    PROFILE_SILICA_TOROID_MICRORESONATOR, PROFILE_SILICON_PHONONIC_CRYSTAL,
};
use hyperii_crypto::HgeiV3;

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_cooling_entries(count: usize) -> Vec<SidebandCoolingSampleEntry> {
    (0..count)
        .map(|i| SidebandCoolingSampleEntry {
            sample_index: i as u32,
            laser_detuning_mhz: -5_200 + ((i as i32 % 40) * 10),
            anti_stokes_cps: 480_000 + ((i as u32 % 30) * 1_500),
            intracavity_photons_k: 120 + (i as u32 % 15),
            instantaneous_phonon_milli: 85 + (i as u16 % 8),
            sample_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_transduction_entries(count: usize) -> Vec<PhononTransductionTelemetryEntry> {
    (0..count)
        .map(|i| PhononTransductionTelemetryEntry {
            channel_id: i as u16,
            cooperativity_factor_c2: 1_600 + ((i as u32 % 8) * 40),
            channel_efficiency_permille: 580 + ((i as u16 % 10) * 12),
            added_noise_quanta_milli: 110 + ((i as u16 % 4) * 10),
            mechanical_q_k: 1_500 + ((i as u32 % 4) * 200),
            entry_digest: [(((i + 1) * 43) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage141_cavity_optomechanics_lifecycle() {
    let mut engine = CavityOptomechanicsEngine::new(0);
    let transceiver = make_hgei(0x81);
    let collector = make_hgei(0x92);

    let samples = sample_cooling_entries(MIN_OPTOMECHANICAL_SAMPLES as usize);
    let telemetry_entries = sample_transduction_entries(4);

    // Epoch 1: Silicon Phononic Crystal Cavity
    let (desc1, wire1) = engine
        .execute_full_cavity_optomechanics(
            PROFILE_SILICON_PHONONIC_CRYSTAL,
            &samples,
            &telemetry_entries,
            5_100, // 5.1 GHz
            1_550, // 1550 nm C-band
            95,    // 0.095 thermal quanta
            650,   // 65.0% transduction efficiency
            1,
            &transceiver.0,
            &collector.0,
        )
        .expect("epoch 1 full lifecycle failed");

    assert_eq!(desc1.magic, CAVITY_OPTOMECHANICS_MAGIC);
    assert_eq!(desc1.optomechanical_epoch, 1);
    assert_eq!(
        desc1.optomechanical_profile,
        PROFILE_SILICON_PHONONIC_CRYSTAL
    );
    assert_eq!(desc1.sample_count, MIN_OPTOMECHANICAL_SAMPLES);
    assert_eq!(desc1.mechanical_freq_mhz, 5_100);
    assert_eq!(desc1.optical_wavelength_nm, 1_550);
    assert_eq!(desc1.thermal_phonon_occupancy_milli, 95);
    assert_eq!(desc1.transduction_efficiency_permille, 650);
    assert_eq!(desc1.quantum_transceiver_node_hgei, transceiver.0);
    assert_eq!(desc1.optical_network_collector_node_hgei, collector.0);
    assert!(desc1.execution_latency_ns <= MAX_OPTOMECHANICS_LATENCY_NS);
    assert_eq!(wire1.len(), CAVITY_OPTOMECHANICS_WIRE_LEN);

    let decoded1 =
        CavityOptomechanicsDescriptor::from_wire_bytes(&wire1).expect("decoding epoch 1 failed");
    assert_eq!(desc1, decoded1);
    assert!(decoded1.verify_mac().is_ok());

    // Epoch 2: Silica Toroid Microresonator
    let (desc2, wire2) = engine
        .execute_full_cavity_optomechanics(
            PROFILE_SILICA_TOROID_MICRORESONATOR,
            &samples,
            &telemetry_entries,
            120, // 120 MHz
            1_550,
            120,
            600,
            2,
            &transceiver.0,
            &collector.0,
        )
        .expect("epoch 2 full lifecycle failed");

    assert_eq!(desc2.optomechanical_epoch, 2);
    assert_eq!(
        desc2.optomechanical_profile,
        PROFILE_SILICA_TOROID_MICRORESONATOR
    );
    assert_ne!(
        desc1.latched_post_optomechanical_state_root,
        desc2.latched_post_optomechanical_state_root
    );
    assert_eq!(wire2.len(), CAVITY_OPTOMECHANICS_WIRE_LEN);

    let decoded2 =
        CavityOptomechanicsDescriptor::from_wire_bytes(&wire2).expect("decoding epoch 2 failed");
    assert_eq!(desc2, decoded2);
    assert!(decoded2.verify_mac().is_ok());

    // Epoch 3: Piezoelectric AlN Nanobeam
    let (desc3, wire3) = engine
        .execute_full_cavity_optomechanics(
            PROFILE_PIEZOELECTRIC_ALN_NANOBEAM,
            &samples,
            &telemetry_entries,
            2_400, // 2.4 GHz
            1_550,
            110,
            700,
            3,
            &transceiver.0,
            &collector.0,
        )
        .expect("epoch 3 full lifecycle failed");
    assert_eq!(desc3.optomechanical_epoch, 3);
    assert_eq!(
        desc3.optomechanical_profile,
        PROFILE_PIEZOELECTRIC_ALN_NANOBEAM
    );
    let decoded3 =
        CavityOptomechanicsDescriptor::from_wire_bytes(&wire3).expect("decoding epoch 3 failed");
    assert_eq!(desc3, decoded3);
    assert!(decoded3.verify_mac().is_ok());

    // Epoch 4: Membrane-in-the-Middle Optical Resonator
    let (desc4, wire4) = engine
        .execute_full_cavity_optomechanics(
            PROFILE_MEMBRANE_IN_THE_MIDDLE,
            &samples,
            &telemetry_entries,
            25, // 25 MHz
            1_064,
            80,
            500,
            4,
            &transceiver.0,
            &collector.0,
        )
        .expect("epoch 4 full lifecycle failed");
    assert_eq!(desc4.optomechanical_epoch, 4);
    assert_eq!(desc4.optomechanical_profile, PROFILE_MEMBRANE_IN_THE_MIDDLE);
    let decoded4 =
        CavityOptomechanicsDescriptor::from_wire_bytes(&wire4).expect("decoding epoch 4 failed");
    assert_eq!(desc4, decoded4);
    assert!(decoded4.verify_mac().is_ok());
}

#[test]
fn integration_stage141_cavity_optomechanics_tamper_matrix() {
    let mut engine = CavityOptomechanicsEngine::new(0);
    let transceiver = make_hgei(0x4A);
    let collector = make_hgei(0x5B);

    let samples = sample_cooling_entries(MIN_OPTOMECHANICAL_SAMPLES as usize);
    let entries = sample_transduction_entries(4);

    let (_desc, wire) = engine
        .execute_full_cavity_optomechanics(
            PROFILE_SILICON_PHONONIC_CRYSTAL,
            &samples,
            &entries,
            5_000,
            1_550,
            90,
            640,
            1,
            &transceiver.0,
            &collector.0,
        )
        .expect("execution failed");

    // Comprehensive 16-point byte corruption verification
    let mutation_offsets = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        4,   // Version
        5,   // Flags
        7,   // Profile low byte
        11,  // Epoch low byte
        15,  // Sample count low byte
        19,  // Mechanical freq low byte
        23,  // Wavelength low byte
        25,  // Thermal phonon low byte
        27,  // Efficiency low byte
        37,  // Transceiver node byte
        69,  // Collector node byte
        105, // Cooling Merkle root byte
        135, // Transduction digest byte
        210, // MAC byte
    ];

    for &idx in &mutation_offsets {
        let mut tampered = wire;
        tampered[idx] ^= 0x4D;
        let res = CavityOptomechanicsDescriptor::from_wire_bytes(&tampered);
        assert!(res.is_err(), "Tamper at wire offset {idx} was not rejected");
    }
}

#[test]
fn integration_stage141_cavity_optomechanics_latency_and_regression() {
    let mut engine = CavityOptomechanicsEngine::new(7);
    let transceiver = make_hgei(0x24);
    let collector = make_hgei(0x35);

    let samples = sample_cooling_entries(MIN_OPTOMECHANICAL_SAMPLES as usize);
    let entries = sample_transduction_entries(4);

    // Initial valid epoch progression from 7 to 8
    let (desc, _) = engine
        .execute_full_cavity_optomechanics(
            PROFILE_SILICON_PHONONIC_CRYSTAL,
            &samples,
            &entries,
            5_000,
            1_550,
            90,
            620,
            8,
            &transceiver.0,
            &collector.0,
        )
        .expect("advance to epoch 8 failed");
    assert!(desc.execution_latency_ns <= MAX_OPTOMECHANICS_LATENCY_NS);

    // Regression attempt: try epoch 8 again (stagnant)
    let err_stagnant =
        engine.execute_step3_latch_optomechanical_state(8, &transceiver.0, &collector.0);
    assert!(matches!(
        err_stagnant,
        Err(CavityOptomechanicsError::NonMonotonicOptomechanicalEpoch {
            current: 8,
            next: 8
        })
    ));

    // Regression attempt: try epoch 6 (historical replay)
    let err_regression =
        engine.execute_step3_latch_optomechanical_state(6, &transceiver.0, &collector.0);
    assert!(matches!(
        err_regression,
        Err(CavityOptomechanicsError::NonMonotonicOptomechanicalEpoch {
            current: 8,
            next: 6
        })
    ));

    // Endpoint collision check
    let err_collision =
        engine.execute_step3_latch_optomechanical_state(9, &transceiver.0, &transceiver.0);
    assert!(matches!(
        err_collision,
        Err(CavityOptomechanicsError::EndpointCollision(_))
    ));
}
