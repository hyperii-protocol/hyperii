#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::subsea_mesh::{
    SubseaMeshDescriptor, SubseaMeshEngine, SubseaMeshError, SubseaRelayHopEntry,
    ThermoclineLayerSample, MAX_MULTIPATH_DELAY_SPREAD_US, MAX_SOUND_SPEED_MPS,
    MAX_SUBSEA_MESH_LATENCY_NS, MEDIUM_BLUE_GREEN_OPTICAL, MEDIUM_HYBRID_ACOUSTIC_OPTICAL,
    MEDIUM_HYDRO_ACOUSTIC_SONAR, MEDIUM_MAGNETO_INDUCTIVE_ULF, MIN_SOUND_SPEED_MPS,
    SUBSEA_MESH_MAGIC, SUBSEA_MESH_WIRE_LEN,
};

#[test]
fn integration_stage122_subsea_mesh_lifecycle() {
    let gateway = HgeiV3([0xC1u8; 32]);
    let auv = HgeiV3([0xC2u8; 32]);
    let mut engine = SubseaMeshEngine::new(gateway, auv, [0x55u8; 32]).expect("subsea engine init");

    let samples = vec![
        ThermoclineLayerSample {
            depth_meters: 50,
            sound_speed_mps: 1_520,
            ambient_noise_db: 68,
            salinity_ppt: 35,
        },
        ThermoclineLayerSample {
            depth_meters: 600,
            sound_speed_mps: 1_490,
            ambient_noise_db: 60,
            salinity_ppt: 34,
        },
        ThermoclineLayerSample {
            depth_meters: 2_500,
            sound_speed_mps: 1_505,
            ambient_noise_db: 52,
            salinity_ppt: 35,
        },
    ];

    let profile_root = engine
        .execute_step1_profile_thermocline_channel(MEDIUM_HYDRO_ACOUSTIC_SONAR, &samples)
        .expect("step 1 profile thermocline");

    let hops: Vec<SubseaRelayHopEntry> = (0..4)
        .map(|i| SubseaRelayHopEntry {
            hop_index: i,
            relay_node_hgei: HgeiV3([(i as u8).wrapping_add(0x41); 32]),
            multipath_delay_spread_us: 28_000 + i * 2_000,
            fec_parity_digest: [(i as u8).wrapping_add(0x61); 32],
        })
        .collect();

    let hop_digest = engine
        .execute_step2_route_acoustic_hop_chain(&[0x88u8; 32], &hops)
        .expect("step 2 hop chain");

    let desc1 = engine
        .execute_step3_latch_subsea_mesh_state(
            1,
            MEDIUM_HYDRO_ACOUSTIC_SONAR,
            4,
            2_500,
            34_000,
            18_400,
            profile_root,
            hop_digest,
        )
        .expect("step 3 latch epoch 1");

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), SUBSEA_MESH_WIRE_LEN);
    assert_eq!(&wire1[0..4], &SUBSEA_MESH_MAGIC);

    let decoded1 = SubseaMeshDescriptor::from_wire_bytes(&wire1).expect("decode epoch 1");
    assert_eq!(decoded1, desc1);
    assert_eq!(decoded1.subsea_epoch, 1);
    assert_eq!(decoded1.acoustic_hop_count, 4);
    assert_eq!(decoded1.operating_depth_meters, 2_500);
    assert_eq!(decoded1.multipath_delay_spread_us, 34_000);
    assert_eq!(decoded1.effective_bitrate_bps, 18_400);

    // Advance across all physical media
    let desc2 = engine
        .execute_step3_latch_subsea_mesh_state(
            2,
            MEDIUM_MAGNETO_INDUCTIVE_ULF,
            2,
            300,
            4_500,
            8_000,
            profile_root,
            hop_digest,
        )
        .expect("epoch 2 MI");
    assert_ne!(desc1.post_routing_state_root, desc2.post_routing_state_root);

    let desc3 = engine
        .execute_step3_latch_subsea_mesh_state(
            3,
            MEDIUM_BLUE_GREEN_OPTICAL,
            1,
            150,
            200,
            10_000_000,
            profile_root,
            hop_digest,
        )
        .expect("epoch 3 optical");
    assert_ne!(desc2.post_routing_state_root, desc3.post_routing_state_root);

    let desc4 = engine
        .execute_step3_latch_subsea_mesh_state(
            4,
            MEDIUM_HYBRID_ACOUSTIC_OPTICAL,
            3,
            1_800,
            22_000,
            250_000,
            profile_root,
            hop_digest,
        )
        .expect("epoch 4 hybrid");
    assert_ne!(desc3.post_routing_state_root, desc4.post_routing_state_root);
}

#[test]
fn integration_stage122_subsea_mesh_16_point_tamper_matrix() {
    let gateway = HgeiV3([0xD1u8; 32]);
    let auv = HgeiV3([0xD2u8; 32]);
    let mut engine = SubseaMeshEngine::new(gateway, auv, [0x66u8; 32]).unwrap();

    let samples = vec![ThermoclineLayerSample {
        depth_meters: 800,
        sound_speed_mps: 1_500,
        ambient_noise_db: 60,
        salinity_ppt: 35,
    }];
    let profile_root = engine
        .execute_step1_profile_thermocline_channel(MEDIUM_HYDRO_ACOUSTIC_SONAR, &samples)
        .unwrap();

    let hops = vec![SubseaRelayHopEntry {
        hop_index: 0,
        relay_node_hgei: HgeiV3([0x33; 32]),
        multipath_delay_spread_us: 20_000,
        fec_parity_digest: [0x44; 32],
    }];
    let hop_digest = engine
        .execute_step2_route_acoustic_hop_chain(&[0x55; 32], &hops)
        .unwrap();

    let desc = engine
        .execute_step3_latch_subsea_mesh_state(
            1,
            MEDIUM_HYDRO_ACOUSTIC_SONAR,
            3,
            800,
            20_000,
            16_000,
            profile_root,
            hop_digest,
        )
        .unwrap();
    let baseline = desc.to_wire_bytes();

    // 1. Buffer underflow
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&baseline[..239]),
        Err(SubseaMeshError::BufferUnderflow { .. })
    ));

    // 2. Invalid magic
    let mut t = baseline;
    t[0] ^= 0xFF;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::InvalidMagic(_))
    ));

    // 3. Invalid version
    let mut t = baseline;
    t[4] = 9;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::InvalidVersion(9))
    ));

    // 4. Invalid stage flags
    let mut t = baseline;
    t[5] = 0x03;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::InvalidStageFlags(0x03))
    ));

    // 5. Unsupported physical medium
    let mut t = baseline;
    t[6..8].copy_from_slice(&0u16.to_be_bytes());
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::UnsupportedMedium(0))
    ));

    // 6. Zero subsea epoch
    let mut t = baseline;
    t[8..12].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::InvalidEpochProgression { .. })
    ));

    // 7. Zero acoustic hop count
    let mut t = baseline;
    t[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::ZeroAcousticHopCount)
    ));

    // 8. Tampered operating depth (MAC mismatch)
    let mut t = baseline;
    t[18] ^= 0x01;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::MacVerificationFailed)
    ));

    // 9. Excessive multipath delay spread
    let mut t = baseline;
    t[20..24].copy_from_slice(&(MAX_MULTIPATH_DELAY_SPREAD_US + 1).to_be_bytes());
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::ExcessiveMultipathDelaySpread { .. })
    ));

    // 10. Zero effective bitrate
    let mut t = baseline;
    t[24..28].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::ZeroEffectiveBitrate)
    ));

    // 11. Latency SLO exceeded
    let mut t = baseline;
    t[28..36].copy_from_slice(&(MAX_SUBSEA_MESH_LATENCY_NS + 1).to_be_bytes());
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::LatencySloExceeded { .. })
    ));

    // 12. Identical endpoints
    let mut t = baseline;
    t[68..100].copy_from_slice(&baseline[36..68]);
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::IdenticalEndpoints)
    ));

    // 13. Tampered channel profile Merkle root
    let mut t = baseline;
    t[108] ^= 0x80;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::MacVerificationFailed)
    ));

    // 14. Tampered hop chain digest
    let mut t = baseline;
    t[145] ^= 0x40;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::MacVerificationFailed)
    ));

    // 15. Non-zero reserved padding
    let mut t = baseline;
    t[202] = 0x01;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::InvalidReservedBytes)
    ));

    // 16. Corrupted MAC tag
    let mut t = baseline;
    t[239] ^= 0x01;
    assert!(matches!(
        SubseaMeshDescriptor::from_wire_bytes(&t),
        Err(SubseaMeshError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage122_subsea_mesh_latency_slo_and_regression_enforcement() {
    let gateway = HgeiV3([0xE1u8; 32]);
    let auv = HgeiV3([0xE2u8; 32]);
    let mut engine = SubseaMeshEngine::new(gateway, auv, [0x77u8; 32]).unwrap();

    assert!(matches!(
        engine.execute_step1_profile_thermocline_channel(MEDIUM_HYDRO_ACOUSTIC_SONAR, &[]),
        Err(SubseaMeshError::EmptyThermoclineSamples)
    ));
    let too_slow = vec![ThermoclineLayerSample {
        depth_meters: 100,
        sound_speed_mps: MIN_SOUND_SPEED_MPS - 1,
        ambient_noise_db: 60,
        salinity_ppt: 35,
    }];
    assert!(matches!(
        engine.execute_step1_profile_thermocline_channel(MEDIUM_HYDRO_ACOUSTIC_SONAR, &too_slow),
        Err(SubseaMeshError::InvalidSoundSpeed { .. })
    ));
    let too_fast = vec![ThermoclineLayerSample {
        depth_meters: 100,
        sound_speed_mps: MAX_SOUND_SPEED_MPS + 1,
        ambient_noise_db: 60,
        salinity_ppt: 35,
    }];
    assert!(matches!(
        engine.execute_step1_profile_thermocline_channel(MEDIUM_HYDRO_ACOUSTIC_SONAR, &too_fast),
        Err(SubseaMeshError::InvalidSoundSpeed { .. })
    ));

    assert!(matches!(
        engine.execute_step2_route_acoustic_hop_chain(&[0x11; 32], &[]),
        Err(SubseaMeshError::EmptyRelayHops)
    ));

    let d1 = engine
        .execute_step3_latch_subsea_mesh_state(
            4,
            MEDIUM_HYDRO_ACOUSTIC_SONAR,
            3,
            1_000,
            25_000,
            12_000,
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
    assert!(d1.execution_latency_ns <= MAX_SUBSEA_MESH_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_latch_subsea_mesh_state(
            3,
            MEDIUM_HYDRO_ACOUSTIC_SONAR,
            3,
            1_000,
            25_000,
            12_000,
            [0x11; 32],
            [0x22; 32]
        ),
        Err(SubseaMeshError::InvalidEpochProgression {
            previous: 4,
            attempted: 3
        })
    ));
}
