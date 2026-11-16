#![forbid(unsafe_code)]
//! # Stage 223 Integration Tests: Ultra-High-Q Mechanical Resonator Gravitational Wave & Dark Matter Phonon Sensor Engine

use hyperii_crypto::gravitational_dark_matter_phonon::{
    make_test_grdw_node, GrdwDescriptor, GrdwGravitationalDarkMatterEngine,
    GrdwGravitationalDarkMatterError, GrdwPhononTelemetryEntry, GrdwResonatorCalibrationEntry,
    FLAG_ALL_GRDW_STAGES, GRDW_GRAVITATIONAL_DARK_MATTER_MAGIC,
    GRDW_GRAVITATIONAL_DARK_MATTER_VERSION, GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN,
    MAX_GRDW_LATENCY_NS, PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
    PROFILE_LEVITATED_NANODIAMOND_DARK_MATTER_DETECTOR,
    PROFILE_PHONON_COUPLED_AXION_QUASIPARTICLE_SEARCH,
    PROFILE_SUPERCONDUCTING_MEMBRANE_GRAVITATIONAL_ANTENNA,
};

fn generate_test_calibrations(count: usize) -> Vec<GrdwResonatorCalibrationEntry> {
    (0..count)
        .map(|i| GrdwResonatorCalibrationEntry {
            resonator_id: i as u32,
            resonance_freq_hz: 5_000 + ((i % 10) as u32) * 200,
            quality_factor_million: 1_000 + ((i % 12) as u32) * 100,
            effective_mass_picograms: 50 + ((i % 8) as u32) * 5,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<GrdwPhononTelemetryEntry> {
    (0..count)
        .map(|i| GrdwPhononTelemetryEntry {
            mode_id: i as u32,
            strain_spectral_density_scaled: 100 + ((i % 10) as u32) * 10,
            dark_matter_scattering_rate_scaled: 50 + ((i % 15) as u32) * 5,
            phonon_coherence_permille: 980 + ((i % 12) as u32),
        })
        .collect()
}

#[test]
fn integration_stage223_grdw_gravitational_dark_matter_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
        PROFILE_LEVITATED_NANODIAMOND_DARK_MATTER_DETECTOR,
        PROFILE_SUPERCONDUCTING_MEMBRANE_GRAVITATIONAL_ANTENNA,
        PROFILE_PHONON_COUPLED_AXION_QUASIPARTICLE_SEARCH,
    ];

    let mut current_epoch = 100;
    let mut engine = GrdwGravitationalDarkMatterEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_grdw_node((0x20 + step_idx) as u8);
        let node_b = make_test_grdw_node((0x90 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_grdw_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("GRDW full lifecycle execution must succeed");

        assert_eq!(wire.len(), GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN);
        assert_eq!(&wire[0..4], &GRDW_GRAVITATIONAL_DARK_MATTER_MAGIC);
        assert_eq!(wire[4], GRDW_GRAVITATIONAL_DARK_MATTER_VERSION);
        assert_eq!(wire[5], FLAG_ALL_GRDW_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_resonator_modes_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_GRDW_LATENCY_NS);

        let decoded = GrdwDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage223_grdw_gravitational_dark_matter_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = GrdwGravitationalDarkMatterEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_grdw_node(0x41);
    let node_b = make_test_grdw_node(0x42);

    let (_desc, wire) = engine
        .execute_full_grdw_lifecycle(
            PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Baseline execution must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile ID byte 0
        8,   // Epoch byte 0
        12,  // Evaluated resonator modes count
        16,  // Mean mechanical quality factor
        20,  // Mean gravitational strain sensitivity
        24,  // Mean dark matter phonon cross-section
        28,  // Mean thermal decoherence rate
        32,  // Mean optomechanical quantum efficiency
        48,  // Tx Master HGEI start
        80,  // Rx Target HGEI start
        112, // Calibration Merkle root start
        144, // Telemetry digest start
    ];

    for &offset in &tamper_offsets {
        let mut tampered_wire = wire;
        tampered_wire[offset] ^= 0x5A;
        let res = GrdwDescriptor::from_wire_bytes(&tampered_wire, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {offset} must be strictly rejected"
        );
    }
}

#[test]
fn integration_stage223_grdw_gravitational_dark_matter_edge_cases() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_grdw_node(0x11);
    let node_b = make_test_grdw_node(0x22);

    let mut engine = GrdwGravitationalDarkMatterEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision
    let collision_res = engine.execute_full_grdw_lifecycle(
        PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
        &calibrations,
        &telemetry,
        51,
        &node_a,
        &node_a,
    );
    assert_eq!(
        collision_res.err(),
        Some(GrdwGravitationalDarkMatterError::EndpointIdentityCollision)
    );

    // Non-monotonic epoch
    let non_mono_res = engine.execute_full_grdw_lifecycle(
        PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
        &calibrations,
        &telemetry,
        49,
        &node_a,
        &node_b,
    );
    assert_eq!(
        non_mono_res.err(),
        Some(GrdwGravitationalDarkMatterError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 49,
        })
    );
}
