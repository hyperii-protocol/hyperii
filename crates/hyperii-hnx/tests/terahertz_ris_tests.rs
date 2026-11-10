#![forbid(unsafe_code)]
//! Integration tests for Stage 134: Terahertz Reconfigurable Intelligent Surface (RIS) & Holographic Beamforming Mesh Engine.

use hyperii_crypto::HgeiV3;
use hyperii_hnx::terahertz_ris::{
    HolographicFocalSpotEntry, RisElementPhaseEntry, TerahertzRisDescriptor, TerahertzRisEngine,
    TerahertzRisError, MAX_TERAHERTZ_RIS_LATENCY_NS, MIN_ARRAY_GAIN_CB,
    PROFILE_CONTINUOUS_VARACTOR_PIN, PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ,
    PROFILE_HOLOGRAPHIC_NEAR_FIELD_MIMO, PROFILE_SIMULTANEOUS_REFLECT_TRANSMIT,
    TERAHERTZ_RIS_MAGIC, TERAHERTZ_RIS_WIRE_LEN,
};

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_elements(count: usize) -> Vec<RisElementPhaseEntry> {
    (0..count)
        .map(|i| RisElementPhaseEntry {
            element_index: i as u32,
            phase_shift_cdeg: ((i as u16 * 450) % 36000),
            reflection_amplitude_permille: 900 + ((i % 80) as u16),
            element_impedance_digest: [(((i + 1) * 17) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_focal_spots(count: usize) -> Vec<HolographicFocalSpotEntry> {
    (0..count)
        .map(|i| HolographicFocalSpotEntry {
            spot_index: i as u32,
            focus_x_mm: 50 * (i as i32),
            focus_y_mm: -25 * (i as i32),
            focus_z_mm: 2000 + (i as i32 * 100),
            spot_intensity_cb: 320,
            spherical_wave_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage134_terahertz_ris_lifecycle() {
    let mut engine = TerahertzRisEngine::new(0);
    let tx = make_hgei(0x11);
    let rx = make_hgei(0x22);

    let elements = sample_elements(128);
    let focal_spots = sample_focal_spots(4);

    // Epoch 1: Continuous Varactor PIN
    let (desc1, wire1) = engine
        .execute_full_terahertz_ris(
            1,
            PROFILE_CONTINUOUS_VARACTOR_PIN,
            &elements,
            &focal_spots,
            140,  // 140 GHz
            220,  // 22.0 dB
            3000, // +30.00 deg
            1000, // +10.00 deg
            &tx,
            &rx,
        )
        .expect("epoch 1");
    assert_eq!(desc1.beam_epoch, 1);
    assert_eq!(desc1.ris_profile, PROFILE_CONTINUOUS_VARACTOR_PIN);
    assert_eq!(desc1.active_elements, 128);
    assert!(desc1.array_gain_cb >= MIN_ARRAY_GAIN_CB);
    assert_eq!(desc1.magic, TERAHERTZ_RIS_MAGIC);
    let decoded1 = TerahertzRisDescriptor::from_wire_bytes(&wire1).expect("decode 1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: Graphene Plasmonic THz
    let (desc2, wire2) = engine
        .execute_full_terahertz_ris(
            2,
            PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ,
            &elements,
            &focal_spots,
            300,   // 300 GHz
            280,   // 28.0 dB
            -4500, // -45.00 deg
            1500,  // +15.00 deg
            &tx,
            &rx,
        )
        .expect("epoch 2");
    assert_eq!(desc2.beam_epoch, 2);
    assert_eq!(desc2.ris_profile, PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ);
    assert_ne!(
        desc1.post_ris_beam_state_root,
        desc2.post_ris_beam_state_root
    );
    let decoded2 = TerahertzRisDescriptor::from_wire_bytes(&wire2).expect("decode 2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: STAR-RIS Simultaneous Reflect / Transmit
    let (desc3, wire3) = engine
        .execute_full_terahertz_ris(
            3,
            PROFILE_SIMULTANEOUS_REFLECT_TRANSMIT,
            &elements,
            &focal_spots,
            500,   // 500 GHz
            350,   // 35.0 dB
            6000,  // +60.00 deg
            -2000, // -20.00 deg
            &tx,
            &rx,
        )
        .expect("epoch 3");
    assert_eq!(desc3.beam_epoch, 3);
    assert_eq!(desc3.ris_profile, PROFILE_SIMULTANEOUS_REFLECT_TRANSMIT);
    assert_ne!(
        desc2.post_ris_beam_state_root,
        desc3.post_ris_beam_state_root
    );
    let decoded3 = TerahertzRisDescriptor::from_wire_bytes(&wire3).expect("decode 3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Holographic Near-Field MIMO
    let (desc4, wire4) = engine
        .execute_full_terahertz_ris(
            4,
            PROFILE_HOLOGRAPHIC_NEAR_FIELD_MIMO,
            &elements,
            &focal_spots,
            850, // 850 GHz
            420, // 42.0 dB
            0,
            0,
            &tx,
            &rx,
        )
        .expect("epoch 4");
    assert_eq!(desc4.beam_epoch, 4);
    assert_eq!(desc4.ris_profile, PROFILE_HOLOGRAPHIC_NEAR_FIELD_MIMO);
    assert_ne!(
        desc3.post_ris_beam_state_root,
        desc4.post_ris_beam_state_root
    );
    let decoded4 = TerahertzRisDescriptor::from_wire_bytes(&wire4).expect("decode 4");
    assert_eq!(decoded4, desc4);
}

#[test]
fn integration_stage134_terahertz_ris_16_point_tamper_matrix() {
    let mut engine = TerahertzRisEngine::new(10);
    let tx = make_hgei(0x33);
    let rx = make_hgei(0x44);

    let elements = sample_elements(64);
    let focal_spots = sample_focal_spots(2);

    let (_desc, wire) = engine
        .execute_full_terahertz_ris(
            11,
            PROFILE_CONTINUOUS_VARACTOR_PIN,
            &elements,
            &focal_spots,
            240,
            200,
            1500,
            500,
            &tx,
            &rx,
        )
        .expect("generate valid descriptor");

    // Comprehensive 16-point tamper field offsets:
    // 0: magic
    // 4: version
    // 5: flags
    // 6: profile
    // 8: epoch
    // 12: active_elements
    // 16: carrier_frequency
    // 20: array_gain
    // 22: reflectivity
    // 24: steering_azimuth
    // 26: steering_elevation
    // 36: transmitter_hgei
    // 68: receiver_hgei
    // 100: element_phase_merkle_root
    // 132: holographic_beam_digest
    // 208: MAC signature
    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 22, 24, 26, 36, 68, 100, 132, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;
        let res = TerahertzRisDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail wire deserialization and validation"
        );
    }
}

#[test]
fn integration_stage134_terahertz_ris_latency_slo_and_regression_enforcement() {
    let mut engine = TerahertzRisEngine::new(50);
    let tx = make_hgei(0x55);
    let rx = make_hgei(0x66);

    let elements = sample_elements(64);
    let focal_spots = sample_focal_spots(2);

    // Initial valid latch to epoch 51
    let (desc51, wire51) = engine
        .execute_full_terahertz_ris(
            51,
            PROFILE_CONTINUOUS_VARACTOR_PIN,
            &elements,
            &focal_spots,
            300,
            250,
            0,
            0,
            &tx,
            &rx,
        )
        .expect("epoch 51");
    assert_eq!(desc51.beam_epoch, 51);
    assert_eq!(wire51.len(), TERAHERTZ_RIS_WIRE_LEN);
    assert!(desc51.execution_latency_ns <= MAX_TERAHERTZ_RIS_LATENCY_NS);

    // Rejection 1: Epoch rollback to 50
    let err_regress = engine.execute_full_terahertz_ris(
        50,
        PROFILE_CONTINUOUS_VARACTOR_PIN,
        &elements,
        &focal_spots,
        300,
        250,
        0,
        0,
        &tx,
        &rx,
    );
    assert_eq!(
        err_regress.unwrap_err(),
        TerahertzRisError::InvalidEpochProgression {
            previous: 51,
            attempted: 50,
        }
    );

    // Rejection 2: Stale epoch replay (attempting 51 again)
    let err_replay = engine.execute_full_terahertz_ris(
        51,
        PROFILE_CONTINUOUS_VARACTOR_PIN,
        &elements,
        &focal_spots,
        300,
        250,
        0,
        0,
        &tx,
        &rx,
    );
    assert_eq!(
        err_replay.unwrap_err(),
        TerahertzRisError::InvalidEpochProgression {
            previous: 51,
            attempted: 51,
        }
    );

    // Rejection 3: Identical endpoints
    let err_ident = engine.execute_full_terahertz_ris(
        52,
        PROFILE_CONTINUOUS_VARACTOR_PIN,
        &elements,
        &focal_spots,
        300,
        250,
        0,
        0,
        &tx,
        &tx,
    );
    assert_eq!(
        err_ident.unwrap_err(),
        TerahertzRisError::IdenticalEndpoints
    );

    // Rejection 4: Out of bounds carrier frequency (> 1000 GHz)
    let err_freq = engine.execute_full_terahertz_ris(
        52,
        PROFILE_CONTINUOUS_VARACTOR_PIN,
        &elements,
        &focal_spots,
        1500, // > 1000 GHz
        250,
        0,
        0,
        &tx,
        &rx,
    );
    assert!(matches!(
        err_freq.unwrap_err(),
        TerahertzRisError::InvalidCarrierFrequency { .. }
    ));
}
