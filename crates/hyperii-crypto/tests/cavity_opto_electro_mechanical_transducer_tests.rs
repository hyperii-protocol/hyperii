#![forbid(unsafe_code)]
//! Integration tests for Stage 149: Cavity Opto-Electro-Mechanical Coherent Transduction & Quantum Microwave-to-Optical State Converter Engine.

use hyperii_crypto::{
    make_test_transducer_node, CavityOptoElectroMechanicalDescriptor,
    CavityOptoElectroMechanicalEngine, CavityOptoElectroMechanicalError,
    OpticalConversionTelemetryEntry, TransducerNodeCalibrationEntry,
    CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_MAGIC,
    CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN, FLAG_ALL_TRANSDUCER_STAGES,
    MAX_ADDED_NOISE_CENTIQUANTA, MAX_CONVERSION_EFFICIENCY_PERMILLE,
    MAX_ELECTROMECHANICAL_COOPERATIVITY, MAX_OPTOMECHANICAL_COOPERATIVITY,
    MAX_TRANSDUCER_LATENCY_NS, MIN_ADDED_NOISE_CENTIQUANTA, MIN_CONVERSION_EFFICIENCY_PERMILLE,
    MIN_ELECTROMECHANICAL_COOPERATIVITY, MIN_OPTOMECHANICAL_COOPERATIVITY,
    PROFILE_ALN_MEMBRANE_SILICON_NITRIDE, PROFILE_ELECTRO_OPTIC_BULK_POCKELS,
    PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL, PROFILE_RARE_EARTH_DOPED_CRYSTAL,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<TransducerNodeCalibrationEntry> {
    (0..count)
        .map(|i| TransducerNodeCalibrationEntry {
            node_index: i as u32,
            microwave_frequency_mhz: 5_200 + ((i as u32 % 20) * 50),
            mechanical_resonance_khz: 15_000 + ((i as u32 % 10) * 100),
            electromechanical_coupling_khz: 300 + ((i as u32 % 15) * 10),
            electromechanical_cooperativity: 140 + ((i as u32 % 25) * 5),
            calibration_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_conversion_readings(count: usize) -> Vec<OpticalConversionTelemetryEntry> {
    (0..count)
        .map(|i| OpticalConversionTelemetryEntry {
            sample_index: i as u32,
            optical_detuning_khz: -15_000,
            optomechanical_coupling_khz: 400 + ((i as u32 % 10) * 15),
            optomechanical_cooperativity: 180 + ((i as u32 % 20) * 8),
            conversion_efficiency_permille: 880 + (i as u16 % 15),
            added_noise_centiquanta: 20 + (i as u16 % 8),
        })
        .collect()
}

#[test]
fn integration_stage149_cavity_transducer_lifecycle() {
    let source_node = make_test_transducer_node(0x10);
    let target_node = make_test_transducer_node(0x20);

    let seed_key = [0x4Au8; 32];
    let engine = CavityOptoElectroMechanicalEngine::new(&seed_key);

    let profiles = [
        PROFILE_ALN_MEMBRANE_SILICON_NITRIDE,
        PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL,
        PROFILE_ELECTRO_OPTIC_BULK_POCKELS,
        PROFILE_RARE_EARTH_DOPED_CRYSTAL,
    ];

    let mut prev_root = [0x11u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(48);
        let readings = sample_conversion_readings(48);

        let desc = engine
            .execute_full_transducer_lifecycle(
                epoch - 1,
                epoch,
                profile,
                5_500,
                1_550,
                &cals,
                &readings,
                &source_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_TRANSDUCER_STAGES);
        assert_eq!(desc.transducer_profile, profile);
        assert_eq!(desc.transducer_epoch, epoch);
        assert_eq!(desc.node_count, 48);
        assert_eq!(desc.microwave_frequency_mhz, 5_500);
        assert_eq!(desc.optical_wavelength_nm, 1_550);
        assert!(desc.electromechanical_cooperativity >= MIN_ELECTROMECHANICAL_COOPERATIVITY);
        assert!(desc.electromechanical_cooperativity <= MAX_ELECTROMECHANICAL_COOPERATIVITY);
        assert!(desc.optomechanical_cooperativity >= MIN_OPTOMECHANICAL_COOPERATIVITY);
        assert!(desc.optomechanical_cooperativity <= MAX_OPTOMECHANICAL_COOPERATIVITY);
        assert!(desc.conversion_efficiency_permille >= MIN_CONVERSION_EFFICIENCY_PERMILLE);
        assert!(desc.conversion_efficiency_permille <= MAX_CONVERSION_EFFICIENCY_PERMILLE);
        assert!(desc.added_noise_centiquanta >= MIN_ADDED_NOISE_CENTIQUANTA);
        assert!(desc.added_noise_centiquanta <= MAX_ADDED_NOISE_CENTIQUANTA);
        assert!(desc.execution_latency_ns <= MAX_TRANSDUCER_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(
            wire.len(),
            CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN
        );

        let parsed = CavityOptoElectroMechanicalDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire decoding and MAC verification must pass");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_transduction_state_root;
    }
}

#[test]
fn integration_stage149_cavity_transducer_tamper_matrix() {
    let source_node = make_test_transducer_node(0x30);
    let target_node = make_test_transducer_node(0x40);

    let seed_key = [0x5Bu8; 32];
    let engine = CavityOptoElectroMechanicalEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_conversion_readings(32);
    let prev_root = [0x22u8; 32];

    let desc = engine
        .execute_full_transducer_lifecycle(
            0,
            1,
            PROFILE_ALN_MEMBRANE_SILICON_NITRIDE,
            6_200,
            1_550,
            &cals,
            &readings,
            &source_node,
            &target_node,
            &prev_root,
        )
        .expect("Transducer setup should succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile byte
        9,   // Transducer epoch byte
        13,  // Node count byte
        17,  // Microwave frequency byte
        21,  // Optical wavelength byte
        25,  // Electromechanical cooperativity byte
        29,  // Optomechanical cooperativity byte
        33,  // Conversion efficiency byte
        35,  // Added noise byte
        45,  // Source HGEI identity byte
        77,  // Target HGEI identity byte
        220, // MAC signature byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = CavityOptoElectroMechanicalDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Decryption/verification must reject tampered byte at offset {offset}"
        );
    }
}

#[test]
fn integration_stage149_cavity_transducer_latency_and_regression() {
    let source_node = make_test_transducer_node(0x70);
    let target_node = make_test_transducer_node(0x80);

    let seed_key = [0x6Cu8; 32];
    let engine = CavityOptoElectroMechanicalEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_conversion_readings(32);
    let prev_root = [0x33u8; 32];

    let start = Instant::now();
    let desc = engine
        .execute_full_transducer_lifecycle(
            0,
            1,
            PROFILE_RARE_EARTH_DOPED_CRYSTAL,
            7_000,
            1_550,
            &cals,
            &readings,
            &source_node,
            &target_node,
            &prev_root,
        )
        .expect("Transducer lifecycle must succeed");
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_nanos() as u64 <= MAX_TRANSDUCER_LATENCY_NS,
        "Total runtime ({:?}) must be under 10.0ms SLO budget",
        elapsed
    );
    assert!(desc.execution_latency_ns <= MAX_TRANSDUCER_LATENCY_NS);

    // Endpoint collision regression
    let collision_err = engine.execute_full_transducer_lifecycle(
        0,
        1,
        PROFILE_RARE_EARTH_DOPED_CRYSTAL,
        7_000,
        1_550,
        &cals,
        &readings,
        &source_node,
        &source_node,
        &prev_root,
    );
    assert!(matches!(
        collision_err,
        Err(CavityOptoElectroMechanicalError::EndpointCollision(_))
    ));

    // Non-monotonic epoch regression
    let epoch_err = engine.execute_full_transducer_lifecycle(
        10,
        10,
        PROFILE_RARE_EARTH_DOPED_CRYSTAL,
        7_000,
        1_550,
        &cals,
        &readings,
        &source_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        epoch_err,
        Err(CavityOptoElectroMechanicalError::NonMonotonicEpoch { .. })
    ));
}
