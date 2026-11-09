#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hnx::photonic_interconnect::{
    PhotonicFlitStripeEntry, PhotonicInterconnectDescriptor, PhotonicInterconnectEngine,
    PhotonicInterconnectError, WdmLambdaChannelEntry, FABRIC_HOLLOW_CORE_PHOTONIC_CRYSTAL,
    FABRIC_SILICON_MICRORING_DWDM, FABRIC_TERAHERTZ_PLASMONIC_WAVEGUIDE,
    FABRIC_UCIE_CO_PACKAGED_OPTICS, MAX_DISPERSION_SKEW_FS, MAX_PHOTONIC_INTERCONNECT_LATENCY_NS,
    MAX_WAVELENGTH_PM, MIN_OPTICAL_SNR_CB, MIN_WAVELENGTH_PM, PHOTONIC_INTERCONNECT_MAGIC,
    PHOTONIC_INTERCONNECT_WIRE_LEN,
};

#[test]
fn integration_stage124_photonic_interconnect_lifecycle() {
    let src_die = HgeiV3([0xE1u8; 32]);
    let dst_die = HgeiV3([0xE2u8; 32]);
    let mut engine = PhotonicInterconnectEngine::new(src_die, dst_die, [0x55u8; 32])
        .expect("photonic engine init");

    let channels: Vec<WdmLambdaChannelEntry> = (0..16)
        .map(|i| WdmLambdaChannelEntry {
            channel_index: i,
            wavelength_pm: 1_310_000 + (i as u32) * 800,
            optical_snr_cb: 265,
            ring_heater_dac_mv: 900 + i * 5,
        })
        .collect();

    let wdm_root = engine
        .execute_step1_calibrate_wdm_lambda_grid(FABRIC_SILICON_MICRORING_DWDM, &channels)
        .expect("step 1 wdm grid calibration");

    let flits: Vec<PhotonicFlitStripeEntry> = (0..8)
        .map(|seq| PhotonicFlitStripeEntry {
            flit_sequence: seq,
            lambda_channel_mask: 0xFFFF,
            chromatic_dispersion_fs: 3_200 + (seq as u32) * 100,
            flit_payload_digest: [(seq as u8).wrapping_add(0x41); 32],
        })
        .collect();

    let stripe_digest = engine
        .execute_step2_stripe_photonic_flits(&flits)
        .expect("step 2 flit striping");

    let desc1 = engine
        .execute_step3_latch_photonic_fabric_state(
            1,
            FABRIC_SILICON_MICRORING_DWDM,
            16,
            256,
            3_900,
            3_200,
            wdm_root,
            stripe_digest,
        )
        .expect("step 3 latch epoch 1");

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), PHOTONIC_INTERCONNECT_WIRE_LEN);
    assert_eq!(&wire1[0..4], &PHOTONIC_INTERCONNECT_MAGIC);

    let decoded1 = PhotonicInterconnectDescriptor::from_wire_bytes(&wire1).expect("decode epoch 1");
    assert_eq!(decoded1, desc1);
    assert_eq!(decoded1.photonic_epoch, 1);
    assert_eq!(decoded1.active_lambda_channels, 16);
    assert_eq!(decoded1.striped_flit_count, 256);
    assert_eq!(decoded1.chromatic_dispersion_skew_fs, 3_900);
    assert_eq!(decoded1.aggregate_bandwidth_gbps, 3_200);

    // Advance across all 4 photonic fabrics
    let desc2 = engine
        .execute_step3_latch_photonic_fabric_state(
            2,
            FABRIC_UCIE_CO_PACKAGED_OPTICS,
            32,
            512,
            2_400,
            6_400,
            wdm_root,
            stripe_digest,
        )
        .expect("epoch 2 UCIe CPO");
    assert_ne!(desc1.post_fabric_state_root, desc2.post_fabric_state_root);

    let desc3 = engine
        .execute_step3_latch_photonic_fabric_state(
            3,
            FABRIC_TERAHERTZ_PLASMONIC_WAVEGUIDE,
            64,
            1_024,
            1_100,
            12_800,
            wdm_root,
            stripe_digest,
        )
        .expect("epoch 3 THz Plasmonic");
    assert_ne!(desc2.post_fabric_state_root, desc3.post_fabric_state_root);

    let desc4 = engine
        .execute_step3_latch_photonic_fabric_state(
            4,
            FABRIC_HOLLOW_CORE_PHOTONIC_CRYSTAL,
            32,
            512,
            800,
            6_400,
            wdm_root,
            stripe_digest,
        )
        .expect("epoch 4 Hollow Core");
    assert_ne!(desc3.post_fabric_state_root, desc4.post_fabric_state_root);
}

#[test]
fn integration_stage124_photonic_interconnect_16_point_tamper_matrix() {
    let src_die = HgeiV3([0xF1u8; 32]);
    let dst_die = HgeiV3([0xF2u8; 32]);
    let mut engine = PhotonicInterconnectEngine::new(src_die, dst_die, [0x66u8; 32]).unwrap();

    let channels = vec![WdmLambdaChannelEntry {
        channel_index: 0,
        wavelength_pm: 1_550_000,
        optical_snr_cb: 250,
        ring_heater_dac_mv: 880,
    }];
    let wdm_root = engine
        .execute_step1_calibrate_wdm_lambda_grid(FABRIC_SILICON_MICRORING_DWDM, &channels)
        .unwrap();

    let flits = vec![PhotonicFlitStripeEntry {
        flit_sequence: 1,
        lambda_channel_mask: 0xFF,
        chromatic_dispersion_fs: 2_500,
        flit_payload_digest: [0x33; 32],
    }];
    let stripe_digest = engine.execute_step2_stripe_photonic_flits(&flits).unwrap();

    let desc = engine
        .execute_step3_latch_photonic_fabric_state(
            1,
            FABRIC_SILICON_MICRORING_DWDM,
            8,
            64,
            2_500,
            1_600,
            wdm_root,
            stripe_digest,
        )
        .unwrap();
    let baseline = desc.to_wire_bytes();

    // 1. Buffer underflow
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&baseline[..239]),
        Err(PhotonicInterconnectError::BufferUnderflow { .. })
    ));

    // 2. Invalid magic
    let mut t = baseline;
    t[0] ^= 0xFF;
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::InvalidMagic(_))
    ));

    // 3. Invalid version
    let mut t = baseline;
    t[4] = 9;
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::InvalidVersion(9))
    ));

    // 4. Invalid stage flags
    let mut t = baseline;
    t[5] = 0x07;
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::InvalidStageFlags(0x07))
    ));

    // 5. Unsupported fabric type
    let mut t = baseline;
    t[6..8].copy_from_slice(&0u16.to_be_bytes());
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::UnsupportedFabricType(0))
    ));

    // 6. Zero photonic epoch
    let mut t = baseline;
    t[8..12].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::InvalidEpochProgression { .. })
    ));

    // 7. Zero active lambda channels
    let mut t = baseline;
    t[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::ZeroActiveLambdaChannels)
    ));

    // 8. Zero striped flit count
    let mut t = baseline;
    t[16..20].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::ZeroStripedFlitCount)
    ));

    // 9. Excessive chromatic dispersion skew
    let mut t = baseline;
    t[20..24].copy_from_slice(&(MAX_DISPERSION_SKEW_FS + 1).to_be_bytes());
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::ExcessiveDispersionSkew { .. })
    ));

    // 10. Zero aggregate bandwidth
    let mut t = baseline;
    t[24..28].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::ZeroAggregateBandwidth)
    ));

    // 11. Latency SLO exceeded
    let mut t = baseline;
    t[28..36].copy_from_slice(&(MAX_PHOTONIC_INTERCONNECT_LATENCY_NS + 1).to_be_bytes());
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::LatencySloExceeded { .. })
    ));

    // 12. Identical endpoints
    let mut t = baseline;
    t[68..100].copy_from_slice(&baseline[36..68]);
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::IdenticalEndpoints)
    ));

    // 13. Tampered WDM grid Merkle root
    let mut t = baseline;
    t[108] ^= 0x80;
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::MacVerificationFailed)
    ));

    // 14. Tampered flit stripe digest
    let mut t = baseline;
    t[144] ^= 0x40;
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::MacVerificationFailed)
    ));

    // 15. Non-zero reserved padding
    let mut t = baseline;
    t[201] = 0x01;
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::InvalidReservedBytes)
    ));

    // 16. Corrupted MAC tag
    let mut t = baseline;
    t[239] ^= 0x01;
    assert!(matches!(
        PhotonicInterconnectDescriptor::from_wire_bytes(&t),
        Err(PhotonicInterconnectError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage124_photonic_interconnect_latency_slo_and_regression_enforcement() {
    let src_die = HgeiV3([0xA1u8; 32]);
    let dst_die = HgeiV3([0xA2u8; 32]);
    let mut engine = PhotonicInterconnectEngine::new(src_die, dst_die, [0x77u8; 32]).unwrap();

    assert!(matches!(
        engine.execute_step1_calibrate_wdm_lambda_grid(FABRIC_SILICON_MICRORING_DWDM, &[]),
        Err(PhotonicInterconnectError::EmptyWdmChannels)
    ));

    let too_low_lambda = vec![WdmLambdaChannelEntry {
        channel_index: 0,
        wavelength_pm: MIN_WAVELENGTH_PM - 1,
        optical_snr_cb: MIN_OPTICAL_SNR_CB,
        ring_heater_dac_mv: 800,
    }];
    assert!(matches!(
        engine.execute_step1_calibrate_wdm_lambda_grid(
            FABRIC_SILICON_MICRORING_DWDM,
            &too_low_lambda
        ),
        Err(PhotonicInterconnectError::OutOfBandWavelength { .. })
    ));

    let too_high_lambda = vec![WdmLambdaChannelEntry {
        channel_index: 0,
        wavelength_pm: MAX_WAVELENGTH_PM + 1,
        optical_snr_cb: MIN_OPTICAL_SNR_CB,
        ring_heater_dac_mv: 800,
    }];
    assert!(matches!(
        engine.execute_step1_calibrate_wdm_lambda_grid(
            FABRIC_SILICON_MICRORING_DWDM,
            &too_high_lambda
        ),
        Err(PhotonicInterconnectError::OutOfBandWavelength { .. })
    ));

    assert!(matches!(
        engine.execute_step2_stripe_photonic_flits(&[]),
        Err(PhotonicInterconnectError::EmptyFlitStripes)
    ));

    let zero_mask_flit = vec![PhotonicFlitStripeEntry {
        flit_sequence: 1,
        lambda_channel_mask: 0,
        chromatic_dispersion_fs: 1_000,
        flit_payload_digest: [0x11; 32],
    }];
    assert!(matches!(
        engine.execute_step2_stripe_photonic_flits(&zero_mask_flit),
        Err(PhotonicInterconnectError::ZeroLambdaChannelMask)
    ));

    let d1 = engine
        .execute_step3_latch_photonic_fabric_state(
            5,
            FABRIC_SILICON_MICRORING_DWDM,
            16,
            64,
            2_000,
            1_600,
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
    assert!(d1.execution_latency_ns <= MAX_PHOTONIC_INTERCONNECT_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_latch_photonic_fabric_state(
            4,
            FABRIC_SILICON_MICRORING_DWDM,
            16,
            64,
            2_000,
            1_600,
            [0x11; 32],
            [0x22; 32],
        ),
        Err(PhotonicInterconnectError::InvalidEpochProgression {
            previous: 5,
            attempted: 4
        })
    ));
}
