#![forbid(unsafe_code)]
//! Integration tests for Stage 153: Quantum Diamond Color Center (SiV/SnV) Single-Photon Memory & Deterministic Spin-Photon Entanglement Interface Engine.

use hyperii_crypto::{
    make_test_siv_node, ColorCenterCalibrationEntry, QuantumDiamondSivDescriptor,
    QuantumDiamondSivEngine, QuantumDiamondSivError, SpinPhotonTelemetryEntry,
    FLAG_ALL_COLOR_CENTER_STAGES, MAX_COLOR_CENTER_LATENCY_NS, MAX_COLOR_CENTER_SITES,
    MAX_DEBYE_WALLER_PERMILLE, MAX_ENTANGLEMENT_FIDELITY_PERMILLE, MAX_GROUND_STATE_SPLITTING_GHZ,
    MAX_PURCELL_FACTOR, MAX_SPIN_COHERENCE_T2_US, MAX_ZPL_WAVELENGTH_PM, MIN_COLOR_CENTER_SITES,
    MIN_DEBYE_WALLER_PERMILLE, MIN_ENTANGLEMENT_FIDELITY_PERMILLE, MIN_GROUND_STATE_SPLITTING_GHZ,
    MIN_PURCELL_FACTOR, MIN_SPIN_COHERENCE_T2_US, MIN_ZPL_WAVELENGTH_PM,
    PROFILE_GERMANIUM_VACANCY_GEV_OPTICAL_INTERFACE, PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING,
    PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY, PROFILE_TIN_VACANCY_SNV_HIGH_TEMP_MEMBRANE,
    QUANTUM_DIAMOND_SIV_MAGIC, QUANTUM_DIAMOND_SIV_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<ColorCenterCalibrationEntry> {
    (0..count)
        .map(|i| ColorCenterCalibrationEntry {
            site_index: i as u32,
            zero_phonon_wavelength_pm: 737_000 + ((i as u32 % 30) * 100),
            ground_state_splitting_ghz: 50 + ((i as u32 % 25) * 10),
            purcell_factor: 30 + ((i as u32 % 20) * 5),
            debye_waller_permille: 720 + ((i as u32 % 15) * 6),
            calibration_digest: [(((i + 1) * 43) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<SpinPhotonTelemetryEntry> {
    (0..count)
        .map(|i| SpinPhotonTelemetryEntry {
            sample_index: i as u32,
            spin_coherence_t2_us: 120 + ((i as u32 % 20) * 15),
            entanglement_fidelity_permille: 993 + (i as u32 % 6),
            photon_indistinguishability_permille: 965 + (i as u16 % 20),
            optical_snr_cb: 360 + (i as u16 % 30),
        })
        .collect()
}

#[test]
fn integration_stage153_quantum_diamond_siv_lifecycle() {
    let emitter_node = make_test_siv_node(0x13);
    let target_node = make_test_siv_node(0x23);

    let seed_key = [0x5Eu8; 32];
    let engine = QuantumDiamondSivEngine::new(&seed_key);

    let profiles = [
        PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY,
        PROFILE_TIN_VACANCY_SNV_HIGH_TEMP_MEMBRANE,
        PROFILE_GERMANIUM_VACANCY_GEV_OPTICAL_INTERFACE,
        PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING,
    ];

    let mut prev_root = [0x14u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(48);
        let readings = sample_telemetry_readings(48);

        let desc = engine
            .execute_full_color_center_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &readings,
                &emitter_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, QUANTUM_DIAMOND_SIV_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_COLOR_CENTER_STAGES);
        assert_eq!(desc.color_center_profile, profile);
        assert_eq!(desc.color_center_epoch, epoch);
        assert_eq!(desc.site_count, 48);
        assert!(desc.site_count >= MIN_COLOR_CENTER_SITES);
        assert!(desc.site_count <= MAX_COLOR_CENTER_SITES);
        assert!(desc.zero_phonon_wavelength_pm >= MIN_ZPL_WAVELENGTH_PM);
        assert!(desc.zero_phonon_wavelength_pm <= MAX_ZPL_WAVELENGTH_PM);
        assert!(desc.ground_state_splitting_ghz >= MIN_GROUND_STATE_SPLITTING_GHZ);
        assert!(desc.ground_state_splitting_ghz <= MAX_GROUND_STATE_SPLITTING_GHZ);
        assert!(desc.debye_waller_permille >= MIN_DEBYE_WALLER_PERMILLE);
        assert!(desc.debye_waller_permille <= MAX_DEBYE_WALLER_PERMILLE);
        assert!(desc.purcell_enhancement_factor >= MIN_PURCELL_FACTOR);
        assert!(desc.purcell_enhancement_factor <= MAX_PURCELL_FACTOR);
        assert!(desc.spin_coherence_t2_us >= MIN_SPIN_COHERENCE_T2_US);
        assert!(desc.spin_coherence_t2_us <= MAX_SPIN_COHERENCE_T2_US);
        assert!(desc.entanglement_fidelity_permille >= MIN_ENTANGLEMENT_FIDELITY_PERMILLE);
        assert!(desc.entanglement_fidelity_permille <= MAX_ENTANGLEMENT_FIDELITY_PERMILLE);
        assert!(desc.execution_latency_ns <= MAX_COLOR_CENTER_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), QUANTUM_DIAMOND_SIV_WIRE_LEN);

        let parsed = QuantumDiamondSivDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire decoding and MAC verification must pass");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_color_center_state_root;
    }
}

#[test]
fn integration_stage153_quantum_diamond_siv_tamper_matrix() {
    let emitter_node = make_test_siv_node(0x33);
    let target_node = make_test_siv_node(0x43);

    let seed_key = [0x7Eu8; 32];
    let engine = QuantumDiamondSivEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_telemetry_readings(32);
    let prev_root = [0x25u8; 32];

    let desc = engine
        .execute_full_color_center_lifecycle(
            0,
            1,
            PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY,
            &cals,
            &readings,
            &emitter_node,
            &target_node,
            &prev_root,
        )
        .expect("Color center setup should succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        6,   // Color center profile byte
        9,   // Color center epoch byte
        13,  // Site count byte
        17,  // ZPL wavelength byte
        21,  // Ground state splitting byte
        25,  // Debye-Waller factor byte
        29,  // Purcell factor byte
        33,  // Spin coherence T2 byte
        37,  // Entanglement fidelity byte
        49,  // Master emitter HGEI byte
        81,  // Target entangled HGEI byte
        220, // MAC signature byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = QuantumDiamondSivDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Decryption/verification must reject tampered byte at offset {offset}"
        );
    }
}

#[test]
fn integration_stage153_quantum_diamond_siv_latency_and_regression() {
    let emitter_node = make_test_siv_node(0x73);
    let target_node = make_test_siv_node(0x83);

    let seed_key = [0x8Fu8; 32];
    let engine = QuantumDiamondSivEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_telemetry_readings(32);
    let prev_root = [0x36u8; 32];

    let start = Instant::now();
    let desc = engine
        .execute_full_color_center_lifecycle(
            0,
            1,
            PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING,
            &cals,
            &readings,
            &emitter_node,
            &target_node,
            &prev_root,
        )
        .expect("Color center lifecycle must succeed");
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_nanos() as u64 <= MAX_COLOR_CENTER_LATENCY_NS,
        "Total runtime ({:?}) must be under 10.0ms SLO budget",
        elapsed
    );
    assert!(desc.execution_latency_ns <= MAX_COLOR_CENTER_LATENCY_NS);

    // Endpoint collision regression
    let collision_err = engine.execute_full_color_center_lifecycle(
        0,
        1,
        PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING,
        &cals,
        &readings,
        &emitter_node,
        &emitter_node,
        &prev_root,
    );
    assert!(matches!(
        collision_err,
        Err(QuantumDiamondSivError::EndpointCollision(_))
    ));

    // Non-monotonic epoch regression
    let epoch_err = engine.execute_full_color_center_lifecycle(
        10,
        10,
        PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING,
        &cals,
        &readings,
        &emitter_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        epoch_err,
        Err(QuantumDiamondSivError::NonMonotonicEpoch { .. })
    ));
}
