#![forbid(unsafe_code)]
//! Integration tests for Stage 152: Superconducting Fluxonium Qubit Quantum Telemetry & Low-Frequency Phase-Coherent Mesh Engine.

use hyperii_hnx::{
    make_test_fluxonium_node, FluxoniumCoherenceTelemetryEntry, FluxoniumRegisterCalibrationEntry,
    SuperconductingFluxoniumDescriptor, SuperconductingFluxoniumEngine,
    SuperconductingFluxoniumError, FLAG_ALL_FLUXONIUM_STAGES, MAX_EXTERNAL_FLUX_MILLIFLUX,
    MAX_FLUXONIUM_FREQ_MHZ, MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE, MAX_FLUXONIUM_LATENCY_NS,
    MAX_FLUXONIUM_SITES, MAX_FLUXONIUM_T1_US, MAX_FLUXONIUM_T2_US, MAX_SUPERINDUCTANCE_NH,
    MIN_EXTERNAL_FLUX_MILLIFLUX, MIN_FLUXONIUM_FREQ_MHZ, MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE,
    MIN_FLUXONIUM_SITES, MIN_FLUXONIUM_T1_US, MIN_FLUXONIUM_T2_US, MIN_SUPERINDUCTANCE_NH,
    PROFILE_BLOUNT_INDUCTOR_3D_CAVITY, PROFILE_DISORDERED_SUPERCONDUCTOR_NB_N,
    PROFILE_JOSEPHSON_JUNCTION_ARRAY_FLUXONIUM, PROFILE_PROTECTED_0_PI_QUBIT_CIRCUIT,
    SUPERCONDUCTING_FLUXONIUM_MAGIC, SUPERCONDUCTING_FLUXONIUM_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<FluxoniumRegisterCalibrationEntry> {
    (0..count)
        .map(|i| FluxoniumRegisterCalibrationEntry {
            site_index: i as u32,
            qubit_frequency_mhz: 300 + ((i as u32 % 25) * 10),
            superinductance_nh: 450 + ((i as u32 % 20) * 15),
            external_flux_milliflux: 490 + ((i as u32 % 10) * 2),
            dispersive_shift_khz: 1200 + ((i as u32 % 15) * 20),
            calibration_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_coherence_readings(count: usize) -> Vec<FluxoniumCoherenceTelemetryEntry> {
    (0..count)
        .map(|i| FluxoniumCoherenceTelemetryEntry {
            sample_index: i as u32,
            relaxation_time_t1_us: 400 + ((i as u32 % 20) * 20),
            coherence_time_t2_us: 150 + ((i as u32 % 15) * 10),
            gate_fidelity_permille: 994 + (i as u32 % 5),
            readout_fidelity_permille: 980 + (i as u16 % 15),
            cavity_photon_number: 5 + (i as u16 % 5),
        })
        .collect()
}

#[test]
fn integration_stage152_superconducting_fluxonium_lifecycle() {
    let origin_node = make_test_fluxonium_node(0x16);
    let dest_node = make_test_fluxonium_node(0x26);

    let seed_key = [0x6Eu8; 32];
    let engine = SuperconductingFluxoniumEngine::new(&seed_key);

    let profiles = [
        PROFILE_JOSEPHSON_JUNCTION_ARRAY_FLUXONIUM,
        PROFILE_DISORDERED_SUPERCONDUCTOR_NB_N,
        PROFILE_BLOUNT_INDUCTOR_3D_CAVITY,
        PROFILE_PROTECTED_0_PI_QUBIT_CIRCUIT,
    ];

    let mut prev_root = [0x13u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(48);
        let readings = sample_coherence_readings(48);

        let desc = engine
            .execute_full_fluxonium_lifecycle(
                epoch - 1,
                epoch,
                profile,
                500,
                500,
                &cals,
                &readings,
                &origin_node,
                &dest_node,
                &prev_root,
            )
            .expect("Superconducting fluxonium lifecycle must succeed");

        assert_eq!(desc.magic, SUPERCONDUCTING_FLUXONIUM_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_FLUXONIUM_STAGES);
        assert_eq!(desc.fluxonium_profile, profile);
        assert_eq!(desc.fluxonium_epoch, epoch);
        assert_eq!(desc.site_count, 48);
        assert!(desc.site_count >= MIN_FLUXONIUM_SITES);
        assert!(desc.site_count <= MAX_FLUXONIUM_SITES);
        assert_eq!(desc.external_flux_milliflux, 500);
        assert!(desc.external_flux_milliflux >= MIN_EXTERNAL_FLUX_MILLIFLUX);
        assert!(desc.external_flux_milliflux <= MAX_EXTERNAL_FLUX_MILLIFLUX);
        assert!(desc.qubit_frequency_mhz >= MIN_FLUXONIUM_FREQ_MHZ);
        assert!(desc.qubit_frequency_mhz <= MAX_FLUXONIUM_FREQ_MHZ);
        assert!(desc.superinductance_nh >= MIN_SUPERINDUCTANCE_NH);
        assert!(desc.superinductance_nh <= MAX_SUPERINDUCTANCE_NH);
        assert!(desc.relaxation_time_t1_us >= MIN_FLUXONIUM_T1_US);
        assert!(desc.relaxation_time_t1_us <= MAX_FLUXONIUM_T1_US);
        assert!(desc.coherence_time_t2_us >= MIN_FLUXONIUM_T2_US);
        assert!(desc.coherence_time_t2_us <= MAX_FLUXONIUM_T2_US);
        assert!(desc.gate_fidelity_permille >= MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE);
        assert!(desc.gate_fidelity_permille <= MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE);
        assert!(desc.execution_latency_ns <= MAX_FLUXONIUM_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), SUPERCONDUCTING_FLUXONIUM_WIRE_LEN);

        let parsed = SuperconductingFluxoniumDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire decoding and MAC verification must pass");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_fluxonium_state_root;
    }
}

#[test]
fn integration_stage152_superconducting_fluxonium_tamper_matrix() {
    let origin_node = make_test_fluxonium_node(0x36);
    let dest_node = make_test_fluxonium_node(0x46);

    let seed_key = [0x8Eu8; 32];
    let engine = SuperconductingFluxoniumEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_coherence_readings(32);
    let prev_root = [0x24u8; 32];

    let desc = engine
        .execute_full_fluxonium_lifecycle(
            0,
            1,
            PROFILE_JOSEPHSON_JUNCTION_ARRAY_FLUXONIUM,
            500,
            500,
            &cals,
            &readings,
            &origin_node,
            &dest_node,
            &prev_root,
        )
        .expect("Fluxonium setup should succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile byte
        9,   // Qubit epoch byte
        13,  // Site count byte
        17,  // Qubit frequency byte
        21,  // Superinductance byte
        25,  // External flux bias byte
        29,  // Relaxation T1 byte
        33,  // Dephasing T2 byte
        37,  // Gate fidelity byte
        49,  // Master HGEI identity byte
        81,  // Target HGEI identity byte
        220, // MAC signature byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = SuperconductingFluxoniumDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Decryption/verification must reject tampered byte at offset {offset}"
        );
    }
}

#[test]
fn integration_stage152_superconducting_fluxonium_latency_and_regression() {
    let origin_node = make_test_fluxonium_node(0x76);
    let dest_node = make_test_fluxonium_node(0x86);

    let seed_key = [0x9Fu8; 32];
    let engine = SuperconductingFluxoniumEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_coherence_readings(32);
    let prev_root = [0x35u8; 32];

    let start = Instant::now();
    let desc = engine
        .execute_full_fluxonium_lifecycle(
            0,
            1,
            PROFILE_PROTECTED_0_PI_QUBIT_CIRCUIT,
            500,
            500,
            &cals,
            &readings,
            &origin_node,
            &dest_node,
            &prev_root,
        )
        .expect("Fluxonium lifecycle must succeed");
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_nanos() as u64 <= MAX_FLUXONIUM_LATENCY_NS,
        "Total runtime ({:?}) must be under 10.0ms SLO budget",
        elapsed
    );
    assert!(desc.execution_latency_ns <= MAX_FLUXONIUM_LATENCY_NS);

    // Endpoint collision regression
    let collision_err = engine.execute_full_fluxonium_lifecycle(
        0,
        1,
        PROFILE_PROTECTED_0_PI_QUBIT_CIRCUIT,
        500,
        500,
        &cals,
        &readings,
        &origin_node,
        &origin_node,
        &prev_root,
    );
    assert!(matches!(
        collision_err,
        Err(SuperconductingFluxoniumError::EndpointCollision(_))
    ));

    // Non-monotonic epoch regression
    let epoch_err = engine.execute_full_fluxonium_lifecycle(
        10,
        10,
        PROFILE_PROTECTED_0_PI_QUBIT_CIRCUIT,
        500,
        500,
        &cals,
        &readings,
        &origin_node,
        &dest_node,
        &prev_root,
    );
    assert!(matches!(
        epoch_err,
        Err(SuperconductingFluxoniumError::NonMonotonicEpoch { .. })
    ));
}
