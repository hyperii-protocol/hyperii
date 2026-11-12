#![forbid(unsafe_code)]
//! Integration tests for Stage 147: Quantum Acoustoelectric Transducer & Surface Acoustic Wave (SAW) Spin-Qubit Resonance Engine.

use hyperii_crypto::{
    make_test_acoustoelectric_node, AcoustoelectricTransducerCalibrationEntry,
    QuantumAcoustoelectricDescriptor, QuantumAcoustoelectricEngine, QuantumAcoustoelectricError,
    SpinQubitResonanceTelemetryEntry, FLAG_ALL_ACOUSTOELECTRIC_STAGES,
    MAX_ACOUSTOELECTRIC_LATENCY_NS, PROFILE_DIAMOND_ZNO_PIEZO_ACOUSTIC,
    PROFILE_GAAS_ALGAAS_QUANTUM_DOT, PROFILE_SILICON_CARBIDE_SIC_DIVACANCY,
    PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN, QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_MAGIC,
    QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<AcoustoelectricTransducerCalibrationEntry> {
    (0..count)
        .map(|i| AcoustoelectricTransducerCalibrationEntry {
            site_index: i as u32,
            rf_resonance_mhz: 2_500 + ((i as u32 % 30) * 40),
            coupling_coefficient_permille: 120 + ((i as u16 % 20) * 10),
            insertion_loss_mdb: 85 + (i as u16 % 15),
            propagation_velocity_m_per_s: 3_400 + (i as u16 % 25),
            calibration_digest: [(((i + 1) * 33) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_resonance_entries(count: usize) -> Vec<SpinQubitResonanceTelemetryEntry> {
    (0..count)
        .map(|i| SpinQubitResonanceTelemetryEntry {
            channel_index: i as u16,
            rabi_frequency_khz: 10_000 + ((i as u32 % 25) * 250),
            spin_coherence_us: 1_500 + ((i as u32 % 20) * 60),
            transduction_fidelity_permille: 960 + (i as u16 % 30),
            state_tomography_purity_permille: 985 + (i as u16 % 10),
            telemetry_digest: [(((i + 1) * 49) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage147_acoustoelectric_transducer_lifecycle() {
    let master = make_test_acoustoelectric_node(0x1A);
    let target = make_test_acoustoelectric_node(0x2A);

    let mut engine = QuantumAcoustoelectricEngine::new(0);

    let cal_entries = sample_calibration_entries(64);
    let res_entries = sample_resonance_entries(8);

    let desc = engine
        .execute_full_acoustoelectric_lifecycle(
            PROFILE_GAAS_ALGAAS_QUANTUM_DOT,
            1,
            master,
            target,
            &cal_entries,
            2_500,
            120,
            &res_entries,
            10_000,
            1_500,
            960,
        )
        .expect("Full acoustoelectric lifecycle should succeed");

    assert_eq!(desc.magic, QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_MAGIC);
    assert_eq!(desc.flags, FLAG_ALL_ACOUSTOELECTRIC_STAGES);
    assert_eq!(desc.transducer_profile, PROFILE_GAAS_ALGAAS_QUANTUM_DOT);
    assert_eq!(desc.transducer_epoch, 1);
    assert_eq!(desc.site_count, 64);
    assert_eq!(desc.rf_center_frequency_mhz, 2_500);
    assert_eq!(desc.coupling_coefficient_permille, 120);
    assert_eq!(desc.spin_rabi_frequency_khz, 10_000);
    assert_eq!(desc.spin_coherence_us, 1_500);
    assert_eq!(desc.transduction_fidelity_permille, 960);
    assert!(desc.execution_latency_ns <= MAX_ACOUSTOELECTRIC_LATENCY_NS);

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN);

    let parsed = QuantumAcoustoelectricDescriptor::from_wire_bytes(&wire)
        .expect("Wire deserialization should succeed");
    assert_eq!(desc, parsed);
}

#[test]
fn integration_stage147_acoustoelectric_transducer_tamper_matrix() {
    let master = make_test_acoustoelectric_node(0x3A);
    let target = make_test_acoustoelectric_node(0x4A);

    let mut engine = QuantumAcoustoelectricEngine::new(0);

    let cal_entries = sample_calibration_entries(32);
    let res_entries = sample_resonance_entries(4);

    let desc = engine
        .execute_full_acoustoelectric_lifecycle(
            PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN,
            1,
            master,
            target,
            &cal_entries,
            3_500,
            180,
            &res_entries,
            15_000,
            2_000,
            970,
        )
        .expect("Full lifecycle should succeed");

    let canonical_wire = desc.to_wire_bytes();

    // Wire length check
    assert!(matches!(
        QuantumAcoustoelectricDescriptor::from_wire_bytes(&canonical_wire[..239]),
        Err(QuantumAcoustoelectricError::WireLengthMismatch { .. })
    ));

    // 16-point tamper rejection matrix
    let tamper_points = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        2,   // Magic byte 2
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile MSB
        7,   // Profile LSB
        8,   // Epoch byte
        12,  // Site count
        16,  // RF freq
        20,  // Rabi freq
        24,  // Coherence us
        28,  // Coupling coeff
        40,  // Master HGEI
        208, // Keyed MAC
    ];

    for &offset in &tamper_points {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0x55;
        let result = QuantumAcoustoelectricDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }
}

#[test]
fn integration_stage147_acoustoelectric_transducer_latency_and_regression() {
    let master = make_test_acoustoelectric_node(0x5A);
    let target = make_test_acoustoelectric_node(0x6A);

    let mut engine = QuantumAcoustoelectricEngine::new(0);

    let cal_entries = sample_calibration_entries(128);
    let res_entries = sample_resonance_entries(16);

    let profiles = [
        PROFILE_GAAS_ALGAAS_QUANTUM_DOT,
        PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN,
        PROFILE_DIAMOND_ZNO_PIEZO_ACOUSTIC,
        PROFILE_SILICON_CARBIDE_SIC_DIVACANCY,
    ];

    let mut current_epoch = 0;
    for &profile in &profiles {
        let next_epoch = current_epoch + 1;
        let start = Instant::now();

        let desc = engine
            .execute_full_acoustoelectric_lifecycle(
                profile,
                next_epoch,
                master,
                target,
                &cal_entries,
                4_000,
                220,
                &res_entries,
                18_000,
                3_000,
                975,
            )
            .expect("Lifecycle should succeed across all profiles");

        let duration = start.elapsed();
        assert!(
            duration.as_nanos() as u64 <= MAX_ACOUSTOELECTRIC_LATENCY_NS,
            "Execution latency must remain within 10ms SLO budget"
        );
        assert_eq!(desc.transducer_profile, profile);
        assert_eq!(desc.transducer_epoch, next_epoch);

        current_epoch = next_epoch;
    }

    // Attempt epoch regression
    let err = engine.execute_full_acoustoelectric_lifecycle(
        PROFILE_GAAS_ALGAAS_QUANTUM_DOT,
        current_epoch, // equal epoch is rejected
        master,
        target,
        &cal_entries,
        4_000,
        220,
        &res_entries,
        18_000,
        3_000,
        975,
    );
    assert!(matches!(
        err,
        Err(QuantumAcoustoelectricError::NonMonotonicAcoustoelectricEpoch { .. })
    ));
}
