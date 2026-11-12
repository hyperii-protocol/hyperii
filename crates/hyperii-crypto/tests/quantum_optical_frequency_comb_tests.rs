#![forbid(unsafe_code)]
//! Integration tests for Stage 151: Quantum Optical Frequency Comb & Verifiable Micro-Resonator Soliton Synthesizer Engine.

use hyperii_crypto::{
    make_test_comb_node, CombChannelCalibrationEntry, QuantumOpticalFrequencyCombDescriptor,
    QuantumOpticalFrequencyCombEngine, QuantumOpticalFrequencyCombError,
    SolitonStabilizationTelemetryEntry, FLAG_ALL_OPTICAL_COMB_STAGES, MAX_CEO_FREQUENCY_MHZ,
    MAX_COMB_LINES, MAX_COMB_OSNR_CB, MAX_OPTICAL_CARRIER_GHZ, MAX_OPTICAL_COMB_LATENCY_NS,
    MAX_PULSE_DURATION_FS, MAX_REPETITION_RATE_GHZ, MAX_RIN_DBC_PER_HZ, MIN_COMB_LINES,
    MIN_COMB_OSNR_CB, MIN_OPTICAL_CARRIER_GHZ, MIN_PULSE_DURATION_FS, MIN_REPETITION_RATE_GHZ,
    MIN_RIN_DBC_PER_HZ, PROFILE_ALUMINUM_GALLIUM_ARSENIDE_ALGAAS_ON_INSULATOR,
    PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_COMB, PROFILE_SILICA_MICRO_TOROID_WHISPERING_GALLERY,
    PROFILE_SILICON_NITRIDE_KERR_MICRO_RESONATOR, QUANTUM_OPTICAL_FREQUENCY_COMB_MAGIC,
    QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<CombChannelCalibrationEntry> {
    (0..count)
        .map(|i| CombChannelCalibrationEntry {
            channel_index: i as u32,
            optical_frequency_ghz: 193_400 + ((i as u32 % 40) * 100),
            loaded_q_thousands: 2_000 + ((i as u32 % 30) * 50),
            optical_power_uw: 180 + ((i as u32 % 25) * 8),
            dispersion_parameter_khz: 140 + ((i as u32 % 15) * 6),
            calibration_digest: [(((i + 1) * 39) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_soliton_readings(count: usize) -> Vec<SolitonStabilizationTelemetryEntry> {
    (0..count)
        .map(|i| SolitonStabilizationTelemetryEntry {
            sample_index: i as u32,
            ceo_frequency_mhz: 21_000 + ((i as u32 % 20) * 80),
            comb_osnr_cb: 480 + ((i as u32 % 25) * 8),
            pulse_duration_fs: 110 + ((i as u32 % 15) * 6),
            rin_dbc_per_hz: 140 + ((i as u32 % 10) * 2),
            phase_lock_error_urad: 220 + ((i as u32 % 12) * 15),
        })
        .collect()
}

#[test]
fn integration_stage151_quantum_frequency_comb_lifecycle() {
    let source_node = make_test_comb_node(0x12);
    let target_node = make_test_comb_node(0x22);

    let seed_key = [0x4Eu8; 32];
    let engine = QuantumOpticalFrequencyCombEngine::new(&seed_key);

    let profiles = [
        PROFILE_SILICON_NITRIDE_KERR_MICRO_RESONATOR,
        PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_COMB,
        PROFILE_SILICA_MICRO_TOROID_WHISPERING_GALLERY,
        PROFILE_ALUMINUM_GALLIUM_ARSENIDE_ALGAAS_ON_INSULATOR,
    ];

    let mut prev_root = [0x13u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(48);
        let readings = sample_soliton_readings(48);

        let desc = engine
            .execute_full_comb_lifecycle(
                epoch - 1,
                epoch,
                profile,
                195_000,
                100,
                &cals,
                &readings,
                &source_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, QUANTUM_OPTICAL_FREQUENCY_COMB_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_OPTICAL_COMB_STAGES);
        assert_eq!(desc.comb_profile, profile);
        assert_eq!(desc.comb_epoch, epoch);
        assert_eq!(desc.line_count, 48);
        assert!(desc.line_count >= MIN_COMB_LINES);
        assert!(desc.line_count <= MAX_COMB_LINES);
        assert_eq!(desc.carrier_frequency_ghz, 195_000);
        assert_eq!(desc.repetition_rate_ghz, 100);
        assert!(desc.carrier_frequency_ghz >= MIN_OPTICAL_CARRIER_GHZ);
        assert!(desc.carrier_frequency_ghz <= MAX_OPTICAL_CARRIER_GHZ);
        assert!(desc.repetition_rate_ghz >= MIN_REPETITION_RATE_GHZ);
        assert!(desc.repetition_rate_ghz <= MAX_REPETITION_RATE_GHZ);
        assert!(desc.ceo_frequency_mhz <= MAX_CEO_FREQUENCY_MHZ);
        assert!(desc.comb_osnr_cb >= MIN_COMB_OSNR_CB);
        assert!(desc.comb_osnr_cb <= MAX_COMB_OSNR_CB);
        assert!(desc.pulse_duration_fs >= MIN_PULSE_DURATION_FS);
        assert!(desc.pulse_duration_fs <= MAX_PULSE_DURATION_FS);
        assert!(desc.rin_dbc_per_hz >= MIN_RIN_DBC_PER_HZ);
        assert!(desc.rin_dbc_per_hz <= MAX_RIN_DBC_PER_HZ);
        assert!(desc.execution_latency_ns <= MAX_OPTICAL_COMB_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN);

        let parsed = QuantumOpticalFrequencyCombDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire decoding and MAC verification must pass");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_comb_state_root;
    }
}

#[test]
fn integration_stage151_quantum_frequency_comb_tamper_matrix() {
    let source_node = make_test_comb_node(0x32);
    let target_node = make_test_comb_node(0x42);

    let seed_key = [0x5Fu8; 32];
    let engine = QuantumOpticalFrequencyCombEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_soliton_readings(32);
    let prev_root = [0x24u8; 32];

    let desc = engine
        .execute_full_comb_lifecycle(
            0,
            1,
            PROFILE_SILICON_NITRIDE_KERR_MICRO_RESONATOR,
            194_000,
            120,
            &cals,
            &readings,
            &source_node,
            &target_node,
            &prev_root,
        )
        .expect("Comb setup should succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile byte
        9,   // Comb epoch byte
        13,  // Line count byte
        17,  // Carrier frequency byte
        21,  // Repetition rate byte
        25,  // CEO frequency byte
        29,  // OSNR byte
        33,  // Pulse duration byte
        37,  // RIN byte
        49,  // Source HGEI identity byte
        81,  // Target HGEI identity byte
        220, // MAC signature byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = QuantumOpticalFrequencyCombDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Decryption/verification must reject tampered byte at offset {offset}"
        );
    }
}

#[test]
fn integration_stage151_quantum_frequency_comb_latency_and_regression() {
    let source_node = make_test_comb_node(0x72);
    let target_node = make_test_comb_node(0x82);

    let seed_key = [0x6Fu8; 32];
    let engine = QuantumOpticalFrequencyCombEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_soliton_readings(32);
    let prev_root = [0x35u8; 32];

    let start = Instant::now();
    let desc = engine
        .execute_full_comb_lifecycle(
            0,
            1,
            PROFILE_ALUMINUM_GALLIUM_ARSENIDE_ALGAAS_ON_INSULATOR,
            196_000,
            200,
            &cals,
            &readings,
            &source_node,
            &target_node,
            &prev_root,
        )
        .expect("Comb lifecycle must succeed");
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_nanos() as u64 <= MAX_OPTICAL_COMB_LATENCY_NS,
        "Total runtime ({:?}) must be under 10.0ms SLO budget",
        elapsed
    );
    assert!(desc.execution_latency_ns <= MAX_OPTICAL_COMB_LATENCY_NS);

    // Endpoint collision regression
    let collision_err = engine.execute_full_comb_lifecycle(
        0,
        1,
        PROFILE_ALUMINUM_GALLIUM_ARSENIDE_ALGAAS_ON_INSULATOR,
        196_000,
        200,
        &cals,
        &readings,
        &source_node,
        &source_node,
        &prev_root,
    );
    assert!(matches!(
        collision_err,
        Err(QuantumOpticalFrequencyCombError::EndpointCollision(_))
    ));

    // Non-monotonic epoch regression
    let epoch_err = engine.execute_full_comb_lifecycle(
        10,
        10,
        PROFILE_ALUMINUM_GALLIUM_ARSENIDE_ALGAAS_ON_INSULATOR,
        196_000,
        200,
        &cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        epoch_err,
        Err(QuantumOpticalFrequencyCombError::NonMonotonicEpoch { .. })
    ));
}
