#![forbid(unsafe_code)]
//! Integration tests for Stage 142: Sub-Kelvin Superconducting Kinetic Inductance Traveling-Wave Parametric Amplifier (KITWPA) Mesh Engine.

use hyperii_crypto::HgeiV3;
use hyperii_hnx::kitwpa_parametric_amplifier::{
    FwmPumpCalibrationEntry, GainCompressionTelemetryEntry, KitwpaParametricAmplifierDescriptor,
    KitwpaParametricAmplifierEngine, KitwpaParametricAmplifierError,
    KITWPA_PARAMETRIC_AMPLIFIER_MAGIC, KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN, MAX_KITWPA_LATENCY_NS,
    MIN_KITWPA_SPECTRAL_POINTS, PROFILE_GRANULAR_ALUMINUM_GRAL, PROFILE_HIGH_TC_YBC_CUPRATE,
    PROFILE_NBTIN_DISPERSION_ENGINEERED, PROFILE_VANADIUM_SILICON_V3SI,
};

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_fwm_pump_entries(count: usize) -> Vec<FwmPumpCalibrationEntry> {
    (0..count)
        .map(|i| FwmPumpCalibrationEntry {
            sample_index: i as u32,
            pump_frequency_mhz: 11_800 + ((i as u32 % 25) * 10),
            pump_power_tenth_dbm: -340 + (i as i16 % 8),
            phase_mismatch_rad_milli: -15 + (i as i16 % 6),
            sample_digest: [(((i + 1) * 29) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_gain_compression_entries(count: usize) -> Vec<GainCompressionTelemetryEntry> {
    (0..count)
        .map(|i| GainCompressionTelemetryEntry {
            channel_id: i as u16,
            signal_frequency_mhz: 5_800 + ((i as u32 % 8) * 150),
            gain_cb: 2_150 + ((i as u16 % 6) * 15),
            p1db_tenth_dbm: -610 + (i as i16 % 4),
            noise_temp_mk: 130 + (i as u16 % 8),
            entry_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage142_kitwpa_parametric_amplifier_lifecycle() {
    let mut engine = KitwpaParametricAmplifierEngine::new(0);
    let readout = make_hgei(0x61);
    let receiver = make_hgei(0x72);

    let samples = sample_fwm_pump_entries(MIN_KITWPA_SPECTRAL_POINTS as usize);
    let telemetry_entries = sample_gain_compression_entries(4);

    // Epoch 1: NbTiN Dispersion Engineered Line
    let (desc1, wire1) = engine
        .execute_full_kitwpa_amplifier(
            PROFILE_NBTIN_DISPERSION_ENGINEERED,
            &samples,
            &telemetry_entries,
            4_200, // 4.2 GHz 3-dB BW
            6_200, // 6.2 GHz center freq
            2_200, // 22.0 dB gain
            140,   // 140 mK noise temp
            1,
            &readout.0,
            &receiver.0,
        )
        .expect("epoch 1 full lifecycle failed");

    assert_eq!(desc1.magic, KITWPA_PARAMETRIC_AMPLIFIER_MAGIC);
    assert_eq!(desc1.amplifier_epoch, 1);
    assert_eq!(desc1.amplifier_profile, PROFILE_NBTIN_DISPERSION_ENGINEERED);
    assert_eq!(desc1.spectral_points, MIN_KITWPA_SPECTRAL_POINTS);
    assert_eq!(desc1.gain_bandwidth_mhz, 4_200);
    assert_eq!(desc1.center_frequency_mhz, 6_200);
    assert_eq!(desc1.amplifier_gain_cb, 2_200);
    assert_eq!(desc1.noise_temperature_mk, 140);
    assert_eq!(desc1.quantum_readout_source_node_hgei, readout.0);
    assert_eq!(desc1.cryogenic_receiver_node_hgei, receiver.0);
    assert!(desc1.execution_latency_ns <= MAX_KITWPA_LATENCY_NS);
    assert_eq!(wire1.len(), KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN);

    let decoded1 = KitwpaParametricAmplifierDescriptor::from_wire_bytes(&wire1)
        .expect("decoding epoch 1 failed");
    assert_eq!(desc1, decoded1);
    assert!(decoded1.verify_mac().is_ok());

    // Epoch 2: Granular Aluminum (grAl) High-Impedance Line
    let (desc2, wire2) = engine
        .execute_full_kitwpa_amplifier(
            PROFILE_GRANULAR_ALUMINUM_GRAL,
            &samples,
            &telemetry_entries,
            3_800,
            5_900,
            2_350,
            125,
            2,
            &readout.0,
            &receiver.0,
        )
        .expect("epoch 2 full lifecycle failed");

    assert_eq!(desc2.amplifier_epoch, 2);
    assert_eq!(desc2.amplifier_profile, PROFILE_GRANULAR_ALUMINUM_GRAL);
    assert_ne!(
        desc1.latched_post_amplifier_state_root,
        desc2.latched_post_amplifier_state_root
    );
    assert_eq!(wire2.len(), KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN);

    let decoded2 = KitwpaParametricAmplifierDescriptor::from_wire_bytes(&wire2)
        .expect("decoding epoch 2 failed");
    assert_eq!(desc2, decoded2);
    assert!(decoded2.verify_mac().is_ok());

    // Epoch 3: Vanadium Silicon (V3Si) Alloy
    let (desc3, wire3) = engine
        .execute_full_kitwpa_amplifier(
            PROFILE_VANADIUM_SILICON_V3SI,
            &samples,
            &telemetry_entries,
            4_500,
            7_000,
            2_100,
            155,
            3,
            &readout.0,
            &receiver.0,
        )
        .expect("epoch 3 full lifecycle failed");
    assert_eq!(desc3.amplifier_epoch, 3);
    assert_eq!(desc3.amplifier_profile, PROFILE_VANADIUM_SILICON_V3SI);
    let decoded3 = KitwpaParametricAmplifierDescriptor::from_wire_bytes(&wire3)
        .expect("decoding epoch 3 failed");
    assert_eq!(desc3, decoded3);
    assert!(decoded3.verify_mac().is_ok());

    // Epoch 4: High-Tc YBCO Cuprate Thin Film
    let (desc4, wire4) = engine
        .execute_full_kitwpa_amplifier(
            PROFILE_HIGH_TC_YBC_CUPRATE,
            &samples,
            &telemetry_entries,
            5_000,
            8_000,
            1_950,
            280, // 280 mK intermediate temp
            4,
            &readout.0,
            &receiver.0,
        )
        .expect("epoch 4 full lifecycle failed");
    assert_eq!(desc4.amplifier_epoch, 4);
    assert_eq!(desc4.amplifier_profile, PROFILE_HIGH_TC_YBC_CUPRATE);
    let decoded4 = KitwpaParametricAmplifierDescriptor::from_wire_bytes(&wire4)
        .expect("decoding epoch 4 failed");
    assert_eq!(desc4, decoded4);
    assert!(decoded4.verify_mac().is_ok());
}

#[test]
fn integration_stage142_kitwpa_parametric_amplifier_tamper_matrix() {
    let mut engine = KitwpaParametricAmplifierEngine::new(0);
    let readout = make_hgei(0x3B);
    let receiver = make_hgei(0x4C);

    let samples = sample_fwm_pump_entries(MIN_KITWPA_SPECTRAL_POINTS as usize);
    let entries = sample_gain_compression_entries(4);

    let (_desc, wire) = engine
        .execute_full_kitwpa_amplifier(
            PROFILE_NBTIN_DISPERSION_ENGINEERED,
            &samples,
            &entries,
            4_000,
            6_000,
            2_000,
            140,
            1,
            &readout.0,
            &receiver.0,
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
        15,  // Spectral points low byte
        19,  // Bandwidth low byte
        23,  // Center freq low byte
        25,  // Gain low byte
        27,  // Noise temp low byte
        37,  // Readout node byte
        69,  // Receiver node byte
        105, // Phase matching Merkle root byte
        135, // Gain compression digest byte
        210, // MAC byte
    ];

    for &idx in &mutation_offsets {
        let mut tampered = wire;
        tampered[idx] ^= 0x55;
        let res = KitwpaParametricAmplifierDescriptor::from_wire_bytes(&tampered);
        assert!(res.is_err(), "Tamper at wire offset {idx} was not rejected");
    }
}

#[test]
fn integration_stage142_kitwpa_parametric_amplifier_latency_and_regression() {
    let mut engine = KitwpaParametricAmplifierEngine::new(12);
    let readout = make_hgei(0x7D);
    let receiver = make_hgei(0x8E);

    let samples = sample_fwm_pump_entries(MIN_KITWPA_SPECTRAL_POINTS as usize);
    let entries = sample_gain_compression_entries(4);

    // Initial valid epoch progression from 12 to 13
    let (desc, _) = engine
        .execute_full_kitwpa_amplifier(
            PROFILE_GRANULAR_ALUMINUM_GRAL,
            &samples,
            &entries,
            4_000,
            6_000,
            2_000,
            135,
            13,
            &readout.0,
            &receiver.0,
        )
        .expect("advance to epoch 13 failed");
    assert!(desc.execution_latency_ns <= MAX_KITWPA_LATENCY_NS);

    // Regression attempt: try epoch 13 again (stagnant)
    let err_stagnant = engine.execute_step3_latch_kitwpa_state(13, &readout.0, &receiver.0);
    assert!(matches!(
        err_stagnant,
        Err(KitwpaParametricAmplifierError::NonMonotonicAmplifierEpoch {
            current: 13,
            next: 13
        })
    ));

    // Regression attempt: try epoch 11 (historical replay)
    let err_regression = engine.execute_step3_latch_kitwpa_state(11, &readout.0, &receiver.0);
    assert!(matches!(
        err_regression,
        Err(KitwpaParametricAmplifierError::NonMonotonicAmplifierEpoch {
            current: 13,
            next: 11
        })
    ));

    // Endpoint collision check
    let err_collision = engine.execute_step3_latch_kitwpa_state(14, &readout.0, &readout.0);
    assert!(matches!(
        err_collision,
        Err(KitwpaParametricAmplifierError::EndpointCollision(_))
    ));
}
