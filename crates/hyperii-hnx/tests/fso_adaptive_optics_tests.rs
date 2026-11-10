#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hnx::fso_adaptive_optics::{
    DmActuatorCommandEntry, FsoAdaptiveOpticsDescriptor, FsoAdaptiveOpticsEngine,
    FsoAdaptiveOpticsError, WavefrontSubapertureEntry, FLAG_ALL_FSO_STAGES,
    FSO_ADAPTIVE_OPTICS_MAGIC, FSO_ADAPTIVE_OPTICS_WIRE_LEN, PROFILE_DEEP_FADING_FOG_CLOUD,
    PROFILE_MODERATE_NON_KOLMOGOROV, PROFILE_STRONG_SCINTILLATION, PROFILE_WEAK_RYTOV_KOLMOGOROV,
};
use std::time::{Duration, Instant};

fn make_hgei(tag: u8) -> HgeiV3 {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[15] = tag;
    b[31] = tag;
    HgeiV3(b)
}

#[test]
fn integration_stage130_fso_adaptive_optics_lifecycle() {
    let tx = make_hgei(0x71);
    let rx = make_hgei(0x72);
    let mut engine = FsoAdaptiveOpticsEngine::new(0);

    let subapertures = vec![
        WavefrontSubapertureEntry {
            subaperture_id: 10,
            x_slope_millirad: 8,
            y_slope_millirad: -6,
            spot_intensity_permille: 950,
            phase_variance_digest: [0x11; 32],
        },
        WavefrontSubapertureEntry {
            subaperture_id: 11,
            x_slope_millirad: -4,
            y_slope_millirad: 9,
            spot_intensity_permille: 880,
            phase_variance_digest: [0x22; 32],
        },
        WavefrontSubapertureEntry {
            subaperture_id: 12,
            x_slope_millirad: 12,
            y_slope_millirad: 3,
            spot_intensity_permille: 920,
            phase_variance_digest: [0x33; 32],
        },
    ];

    let actuators = vec![
        DmActuatorCommandEntry {
            actuator_index: 0,
            displacement_nm: 250,
            voltage_command_millivolts: 45_000,
            feedback_syndrome_digest: [0x41; 32],
        },
        DmActuatorCommandEntry {
            actuator_index: 1,
            displacement_nm: -180,
            voltage_command_millivolts: 55_000,
            feedback_syndrome_digest: [0x42; 32],
        },
        DmActuatorCommandEntry {
            actuator_index: 2,
            displacement_nm: 420,
            voltage_command_millivolts: 68_000,
            feedback_syndrome_digest: [0x43; 32],
        },
    ];

    // Epoch 1: Weak Rytov Turbulence / Kolmogorov Spectrum
    let desc1 = engine
        .execute_full_fso_compensation(
            PROFILE_WEAK_RYTOV_KOLMOGOROV,
            1,
            &subapertures,
            &actuators,
            32,
            920,
            80,
            40,
            60,
            tx,
            rx,
        )
        .expect("epoch 1 compensation should succeed");

    assert_eq!(desc1.fso_epoch, 1);
    assert_eq!(desc1.turbulence_profile, PROFILE_WEAK_RYTOV_KOLMOGOROV);
    assert_eq!(desc1.zernike_modes_corrected, 32);
    assert_eq!(desc1.strehl_ratio_permille, 920);
    assert_eq!(desc1.stage_flags, FLAG_ALL_FSO_STAGES);

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), FSO_ADAPTIVE_OPTICS_WIRE_LEN);
    assert_eq!(&wire1[0..4], &FSO_ADAPTIVE_OPTICS_MAGIC);

    let parsed1 = FsoAdaptiveOpticsDescriptor::from_wire_bytes(&wire1).expect("parse wire1");
    assert_eq!(parsed1, desc1);
    assert!(parsed1.verify_mac().is_ok());

    // Epoch 2: Moderate Non-Kolmogorov Anisotropic
    let desc2 = engine
        .execute_full_fso_compensation(
            PROFILE_MODERATE_NON_KOLMOGOROV,
            2,
            &subapertures,
            &actuators,
            48,
            870,
            140,
            60,
            50,
            tx,
            rx,
        )
        .expect("epoch 2 compensation should succeed");
    assert_eq!(desc2.fso_epoch, 2);
    assert_eq!(desc2.turbulence_profile, PROFILE_MODERATE_NON_KOLMOGOROV);
    assert_ne!(
        desc1.post_fso_link_state_root,
        desc2.post_fso_link_state_root
    );

    // Epoch 3: Strong Turbulence / Saturation Scintillation
    let desc3 = engine
        .execute_full_fso_compensation(
            PROFILE_STRONG_SCINTILLATION,
            3,
            &subapertures,
            &actuators,
            64,
            830,
            220,
            100,
            40,
            tx,
            rx,
        )
        .expect("epoch 3 compensation should succeed");
    assert_eq!(desc3.fso_epoch, 3);
    assert_eq!(desc3.turbulence_profile, PROFILE_STRONG_SCINTILLATION);
    assert_ne!(
        desc2.post_fso_link_state_root,
        desc3.post_fso_link_state_root
    );

    // Epoch 4: Deep Fading / Fog & Cloud Penetration Channel
    let desc4 = engine
        .execute_full_fso_compensation(
            PROFILE_DEEP_FADING_FOG_CLOUD,
            4,
            &subapertures,
            &actuators,
            96,
            810,
            240,
            150,
            35,
            tx,
            rx,
        )
        .expect("epoch 4 compensation should succeed");
    assert_eq!(desc4.fso_epoch, 4);
    assert_eq!(desc4.turbulence_profile, PROFILE_DEEP_FADING_FOG_CLOUD);
    assert_ne!(
        desc3.post_fso_link_state_root,
        desc4.post_fso_link_state_root
    );
}

#[test]
#[allow(clippy::type_complexity)]
fn integration_stage130_fso_adaptive_optics_16_point_tamper_matrix() {
    let tx = make_hgei(0x81);
    let rx = make_hgei(0x82);
    let mut engine = FsoAdaptiveOpticsEngine::new(0);

    let subapertures = vec![WavefrontSubapertureEntry {
        subaperture_id: 1,
        x_slope_millirad: 10,
        y_slope_millirad: -10,
        spot_intensity_permille: 900,
        phase_variance_digest: [0x55; 32],
    }];

    let actuators = vec![DmActuatorCommandEntry {
        actuator_index: 0,
        displacement_nm: 200,
        voltage_command_millivolts: 50_000,
        feedback_syndrome_digest: [0x66; 32],
    }];

    let base_desc = engine
        .execute_full_fso_compensation(
            PROFILE_WEAK_RYTOV_KOLMOGOROV,
            1,
            &subapertures,
            &actuators,
            16,
            900,
            100,
            50,
            50,
            tx,
            rx,
        )
        .expect("base descriptor");

    let canonical_wire = base_desc.to_wire_bytes();
    assert_eq!(canonical_wire.len(), FSO_ADAPTIVE_OPTICS_WIRE_LEN);

    // 16 distinct tamper vectors
    let tamper_cases: Vec<(&str, Box<dyn Fn(&mut [u8; FSO_ADAPTIVE_OPTICS_WIRE_LEN])>)> = vec![
        ("01_magic_corrupted", Box::new(|w| w[0] ^= 0xFF)),
        ("02_version_unsupported", Box::new(|w| w[4] = 99)),
        ("03_stage_flags_invalid", Box::new(|w| w[5] = 0x01)),
        (
            "04_profile_unsupported",
            Box::new(|w| {
                w[6] = 0x99;
                w[7] = 0x00;
            }),
        ),
        (
            "05_epoch_zero",
            Box::new(|w| {
                w[8] = 0;
                w[9] = 0;
                w[10] = 0;
                w[11] = 0;
            }),
        ),
        (
            "06_zernike_modes_low",
            Box::new(|w| {
                w[12] = 4; // min is 8
                w[13] = 0;
                w[14] = 0;
                w[15] = 0;
            }),
        ),
        (
            "07_strehl_ratio_low",
            Box::new(|w| {
                let low: u32 = 750; // min is 800
                w[16..20].copy_from_slice(&low.to_le_bytes());
            }),
        ),
        (
            "08_rytov_scintillation_exceeded",
            Box::new(|w| {
                let high: u16 = 300; // max is 250
                w[20..22].copy_from_slice(&high.to_le_bytes());
            }),
        ),
        (
            "09_beam_divergence_low",
            Box::new(|w| {
                let low: u16 = 5; // min is 10
                w[22..24].copy_from_slice(&low.to_le_bytes());
            }),
        ),
        (
            "10_link_margin_low",
            Box::new(|w| {
                let low: u32 = 20; // min is 30
                w[24..28].copy_from_slice(&low.to_le_bytes());
            }),
        ),
        ("11_transmitter_hgei_mutated", Box::new(|w| w[40] ^= 0x01)),
        ("12_receiver_hgei_mutated", Box::new(|w| w[72] ^= 0x02)),
        ("13_wavefront_root_mutated", Box::new(|w| w[105] ^= 0x04)),
        ("14_dm_digest_mutated", Box::new(|w| w[140] ^= 0x08)),
        ("15_reserved_padding_non_zero", Box::new(|w| w[198] = 0x01)),
        ("16_mac_signature_corrupted", Box::new(|w| w[239] ^= 0xAA)),
    ];

    assert_eq!(tamper_cases.len(), 16);

    for (name, mutator) in tamper_cases {
        let mut corrupted = canonical_wire;
        mutator(&mut corrupted);
        let result = FsoAdaptiveOpticsDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper vector '{name}' must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage130_fso_adaptive_optics_slo_latency_and_epoch_regression() {
    let tx = make_hgei(0x91);
    let rx = make_hgei(0x92);
    let mut engine = FsoAdaptiveOpticsEngine::new(5);

    let subapertures = vec![WavefrontSubapertureEntry {
        subaperture_id: 1,
        x_slope_millirad: 5,
        y_slope_millirad: -5,
        spot_intensity_permille: 950,
        phase_variance_digest: [0x11; 32],
    }];

    let actuators = vec![DmActuatorCommandEntry {
        actuator_index: 0,
        displacement_nm: 100,
        voltage_command_millivolts: 40_000,
        feedback_syndrome_digest: [0x22; 32],
    }];

    // Epoch regression check
    let err_epoch = engine.execute_full_fso_compensation(
        PROFILE_WEAK_RYTOV_KOLMOGOROV,
        5, // equal to current 5
        &subapertures,
        &actuators,
        16,
        880,
        100,
        40,
        50,
        tx,
        rx,
    );
    assert!(matches!(
        err_epoch,
        Err(FsoAdaptiveOpticsError::InvalidEpochProgression {
            previous: 5,
            attempted: 5
        })
    ));

    // Low spot intensity rejection
    let bad_subapertures = vec![WavefrontSubapertureEntry {
        subaperture_id: 2,
        x_slope_millirad: 5,
        y_slope_millirad: -5,
        spot_intensity_permille: 50, // below 100
        phase_variance_digest: [0x33; 32],
    }];
    let err_spot = engine.execute_step1_sense_wavefront_distortion(&bad_subapertures);
    assert!(matches!(
        err_spot,
        Err(FsoAdaptiveOpticsError::SubapertureSpotIntensityTooLow { .. })
    ));

    // High actuator voltage rejection
    let bad_actuators = vec![DmActuatorCommandEntry {
        actuator_index: 0,
        displacement_nm: 100,
        voltage_command_millivolts: 250_000, // exceeds 200,000 mV
        feedback_syndrome_digest: [0x44; 32],
    }];
    let err_voltage = engine.execute_step2_compensate_turbulence_modes(
        &bad_actuators,
        PROFILE_WEAK_RYTOV_KOLMOGOROV,
        16,
        850,
        100,
        40,
    );
    assert!(matches!(
        err_voltage,
        Err(FsoAdaptiveOpticsError::ActuatorVoltageExceeded { .. })
    ));

    // Latency SLO exceeded
    let wf_root = engine
        .execute_step1_sense_wavefront_distortion(&subapertures)
        .expect("step 1");
    let dm_digest = engine
        .execute_step2_compensate_turbulence_modes(
            &actuators,
            PROFILE_WEAK_RYTOV_KOLMOGOROV,
            16,
            880,
            100,
            40,
        )
        .expect("step 2");

    let simulated_past_instant = Instant::now()
        .checked_sub(Duration::from_millis(15))
        .unwrap_or_else(Instant::now);

    let err_latency = engine.execute_step3_latch_fso_link_state(
        PROFILE_WEAK_RYTOV_KOLMOGOROV,
        6,
        16,
        880,
        100,
        40,
        50,
        tx,
        rx,
        wf_root,
        dm_digest,
        simulated_past_instant,
    );
    assert!(matches!(
        err_latency,
        Err(FsoAdaptiveOpticsError::LatencySloExceeded { .. })
    ));
}
