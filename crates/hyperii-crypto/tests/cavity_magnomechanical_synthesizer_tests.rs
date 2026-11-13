#![forbid(unsafe_code)]
//! Integration tests for Stage 163: Cavity Magnomechanical Entanglement & Quantum Spin-Phonon Hybrid State Synthesizer Engine.

use hyperii_crypto::{
    make_test_magnomechanical_node, CavityMagnomechanicalDescriptor, CavityMagnomechanicalEngine,
    CavityMagnomechanicalError, MagnomechanicalModeCalibrationEntry, SpinPhononTelemetryEntry,
    CAVITY_MAGNOMECHANICAL_MAGIC, CAVITY_MAGNOMECHANICAL_WIRE_LEN, FLAG_ALL_MAGNOMECHANICAL_STAGES,
    MAX_ENTANGLEMENT_CENTI_EBITS, MAX_MAGNOMECHANICAL_COUPLING_G_KHZ,
    MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE, MAX_MAGNOMECHANICAL_KITTEL_MHZ,
    MAX_MAGNOMECHANICAL_LATENCY_NS, MAX_MAGNOMECHANICAL_MODES, MAX_MAGNOMECHANICAL_PHONON_MHZ,
    MAX_MAGNOMECHANICAL_TEMP_MK, MIN_ENTANGLEMENT_CENTI_EBITS, MIN_MAGNOMECHANICAL_COUPLING_G_KHZ,
    MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE, MIN_MAGNOMECHANICAL_KITTEL_MHZ,
    MIN_MAGNOMECHANICAL_MODES, MIN_MAGNOMECHANICAL_PHONON_MHZ, MIN_MAGNOMECHANICAL_TEMP_MK,
    PROFILE_CHIRAL_SPIN_WAVE_PHONONIC_LATTICE, PROFILE_FERROMAGNETIC_MEMBRANE_COOPERATIVE,
    PROFILE_NANOMAGNETIC_ACOUSTIC_TRANSDUCER, PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
};

fn sample_calibrations(count: usize) -> Vec<MagnomechanicalModeCalibrationEntry> {
    (0..count)
        .map(|i| MagnomechanicalModeCalibrationEntry {
            mode_index: i as u32,
            kittel_frequency_mhz: 8_000 + ((i as u32 % 30) * 120),
            phonon_frequency_mhz: 50 + ((i as u32 % 20) * 15),
            coupling_g_khz: 100 + ((i as u32 % 25) * 20),
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<SpinPhononTelemetryEntry> {
    (0..count)
        .map(|i| SpinPhononTelemetryEntry {
            mode_index: i as u32,
            entanglement_centi_ebits: 110 + ((i as u32 % 15) * 5),
            operating_temp_mk: 20 + ((i as u32 % 10) * 2),
            state_fidelity_permille: 950 + ((i as u32 % 10) * 4),
        })
        .collect()
}

#[test]
fn integration_stage163_magnomechanical_lifecycle() {
    let source_node = make_test_magnomechanical_node(0x15);
    let target_node = make_test_magnomechanical_node(0x25);

    let seed_key = [0x7Cu8; 32];
    let engine = CavityMagnomechanicalEngine::new(&seed_key);

    let profiles = [
        PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
        PROFILE_FERROMAGNETIC_MEMBRANE_COOPERATIVE,
        PROFILE_NANOMAGNETIC_ACOUSTIC_TRANSDUCER,
        PROFILE_CHIRAL_SPIN_WAVE_PHONONIC_LATTICE,
    ];

    let mut prev_root = [0x5Au8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibrations(48);
        let readings = sample_telemetry(48);

        let desc = engine
            .execute_full_magnomechanical_lifecycle(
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

        assert_eq!(desc.magic, CAVITY_MAGNOMECHANICAL_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_MAGNOMECHANICAL_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.mode_count, 48);
        assert!(desc.magnon_frequency_mhz >= MIN_MAGNOMECHANICAL_KITTEL_MHZ);
        assert!(desc.magnon_frequency_mhz <= MAX_MAGNOMECHANICAL_KITTEL_MHZ);
        assert!(desc.phonon_frequency_mhz >= MIN_MAGNOMECHANICAL_PHONON_MHZ);
        assert!(desc.phonon_frequency_mhz <= MAX_MAGNOMECHANICAL_PHONON_MHZ);
        assert!(desc.coupling_g_khz >= MIN_MAGNOMECHANICAL_COUPLING_G_KHZ);
        assert!(desc.coupling_g_khz <= MAX_MAGNOMECHANICAL_COUPLING_G_KHZ);
        assert!(desc.entanglement_centi_ebits >= MIN_ENTANGLEMENT_CENTI_EBITS);
        assert!(desc.entanglement_centi_ebits <= MAX_ENTANGLEMENT_CENTI_EBITS);
        assert!(desc.operating_temp_mk >= MIN_MAGNOMECHANICAL_TEMP_MK);
        assert!(desc.operating_temp_mk <= MAX_MAGNOMECHANICAL_TEMP_MK);
        assert!(desc.state_fidelity_permille >= MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE);
        assert!(desc.state_fidelity_permille <= MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE);
        assert!(desc.execution_latency_ns <= MAX_MAGNOMECHANICAL_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), CAVITY_MAGNOMECHANICAL_WIRE_LEN);

        let parsed = CavityMagnomechanicalDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire deserialization must succeed");
        assert_eq!(parsed, desc);

        prev_root = desc.latched_post_state_root;
    }
}

#[test]
fn integration_stage163_magnomechanical_16_point_tamper_matrix() {
    let source_node = make_test_magnomechanical_node(0x35);
    let target_node = make_test_magnomechanical_node(0x45);

    let seed_key = [0x8Du8; 32];
    let engine = CavityMagnomechanicalEngine::new(&seed_key);

    let cals = sample_calibrations(32);
    let readings = sample_telemetry(32);

    let desc = engine
        .execute_full_magnomechanical_lifecycle(
            10,
            11,
            PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
            &cals,
            &readings,
            &source_node,
            &target_node,
            &[0x66u8; 32],
        )
        .expect("Base lifecycle execution should succeed");

    let canonical_wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // magic
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // mode_count
        16,  // magnon_frequency_mhz
        20,  // phonon_frequency_mhz
        24,  // coupling_g_khz
        28,  // entanglement_centi_ebits
        32,  // operating_temp_mk
        36,  // state_fidelity_permille
        48,  // tx_master_hgei
        80,  // rx_target_hgei
        112, // modes_merkle_root
        176, // latched_post_state_root
    ];

    for &offset in &tamper_offsets {
        let mut tampered = canonical_wire;
        tampered[offset] ^= 0xEE;

        let result = CavityMagnomechanicalDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            result.is_err(),
            "Tampering at wire byte offset {} must be rejected, but succeeded",
            offset
        );
    }

    // Tampering MAC directly must yield MacVerificationFailed
    let mut tampered_mac = canonical_wire;
    tampered_mac[225] ^= 0x33;
    assert_eq!(
        CavityMagnomechanicalDescriptor::from_bytes(&tampered_mac, engine.mac_key()),
        Err(CavityMagnomechanicalError::MacVerificationFailed)
    );
}

#[test]
fn integration_stage163_magnomechanical_edge_cases_and_conformance() {
    let source_node = make_test_magnomechanical_node(0x55);
    let target_node = make_test_magnomechanical_node(0x65);

    let seed_key = [0x9Eu8; 32];
    let engine = CavityMagnomechanicalEngine::new(&seed_key);

    let cals = sample_calibrations(20);
    let readings = sample_telemetry(20);
    let prev_root = [0x77u8; 32];

    assert_eq!(MIN_MAGNOMECHANICAL_MODES, 16);
    assert_eq!(MAX_MAGNOMECHANICAL_MODES, 4096);

    // Non-monotonic epoch check
    let res_epoch = engine.execute_full_magnomechanical_lifecycle(
        15,
        15,
        PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
        &cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        res_epoch,
        Err(CavityMagnomechanicalError::NonMonotonicEpoch { .. })
    ));

    // Endpoint collision check
    let res_coll = engine.execute_full_magnomechanical_lifecycle(
        15,
        16,
        PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
        &cals,
        &readings,
        &source_node,
        &source_node,
        &prev_root,
    );
    assert!(matches!(
        res_coll,
        Err(CavityMagnomechanicalError::EndpointCollision(_))
    ));

    // Mode count bounds check (< 16)
    let small_cals = sample_calibrations(10);
    let res_small = engine.execute_full_magnomechanical_lifecycle(
        15,
        16,
        PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
        &small_cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        res_small,
        Err(CavityMagnomechanicalError::InvalidModeCount { .. })
    ));

    // Unknown profile check
    let res_prof = engine.execute_full_magnomechanical_lifecycle(
        15,
        16,
        77,
        &cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        res_prof,
        Err(CavityMagnomechanicalError::UnknownProfile(77))
    ));

    // Merkle root determinism check
    let root1 = CavityMagnomechanicalEngine::compute_modes_merkle_root(&cals);
    let root2 = CavityMagnomechanicalEngine::compute_modes_merkle_root(&cals);
    assert_eq!(root1, root2);
    assert_ne!(root1, [0u8; 32]);
}
