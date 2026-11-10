#![forbid(unsafe_code)]
//! Integration and 16-Point Tamper Matrix Tests for Stage 128:
//! Autonomous Stratospheric HAPS & Tropospheric Scatter Non-Terrestrial Mesh Engine (`CONF-110`).

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::stratospheric_haps::{
    StratosphericHapsDescriptor, StratosphericHapsEngine, StratosphericHapsError,
    StratosphericWaypointEntry, TroposcatterDiversityBranchEntry,
    FLAG_ALL_STRATOSPHERIC_HAPS_STAGES, MAX_MULTIPATH_FADING_MARGIN_CB,
    MAX_STRATOSPHERIC_ALTITUDE_M, MAX_STRATOSPHERIC_HAPS_LATENCY_NS, MIN_MRC_COMBINED_SNR_CB,
    MIN_SOLAR_RESERVE_PERMILLE, MIN_STRATOSPHERIC_ALTITUDE_M, PLATFORM_HYBRID_LEO_HAPS_OPTICAL_RF,
    PLATFORM_SOLAR_STRATOSPHERIC_GLIDER, PLATFORM_STRATOSPHERIC_SUPERPRESSURE_AEROSTAT,
    PLATFORM_TROPOSCATTER_BLOS_QUAD_DIVERSITY, STRATOSPHERIC_HAPS_MAGIC,
    STRATOSPHERIC_HAPS_WIRE_LEN,
};

fn build_waypoints(count: u32) -> Vec<StratosphericWaypointEntry> {
    (0..count)
        .map(|i| StratosphericWaypointEntry {
            waypoint_index: i,
            altitude_meters: 19_800 + (i % 5) * 300,
            solar_battery_reserve_permille: 720 + ((i % 4) as u16) * 20,
            kinematic_ephemeris_digest: [(i as u8).wrapping_add(0x31); 32],
        })
        .collect()
}

fn build_branches(count: u16) -> Vec<TroposcatterDiversityBranchEntry> {
    (0..count)
        .map(|i| TroposcatterDiversityBranchEntry {
            branch_index: i,
            branch_snr_cb: 210 + (i % 4) * 10,
            fading_margin_cb: 130 + (i % 3) * 10,
            equalizer_syndrome_digest: [(i as u8).wrapping_add(0x61); 32],
        })
        .collect()
}

#[test]
fn integration_stage128_stratospheric_haps_lifecycle() {
    let haps = HgeiV3([0xC1u8; 32]);
    let terminal = HgeiV3([0xC2u8; 32]);
    let mut engine =
        StratosphericHapsEngine::new(haps, terminal, [0x66u8; 32]).expect("engine init");

    let platforms = [
        PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
        PLATFORM_STRATOSPHERIC_SUPERPRESSURE_AEROSTAT,
        PLATFORM_TROPOSCATTER_BLOS_QUAD_DIVERSITY,
        PLATFORM_HYBRID_LEO_HAPS_OPTICAL_RF,
    ];

    for (idx, &platform) in platforms.iter().enumerate() {
        let epoch = (idx + 1) as u32;
        let waypoints = build_waypoints(8);
        let ephem_root = engine
            .execute_step1_stabilize_stratospheric_station(platform, &waypoints)
            .expect("step 1 station keeping");

        let branches = build_branches(4);
        let mrc_digest = engine
            .execute_step2_combine_troposcatter_diversity(&branches)
            .expect("step 2 troposcatter mrc");

        let desc = engine
            .execute_step3_latch_stratospheric_mesh_state(
                epoch, platform, 64, 2_400, 225, 140, 20_500, ephem_root, mrc_digest,
            )
            .expect("step 3 latch");

        assert_eq!(desc.magic, STRATOSPHERIC_HAPS_MAGIC);
        assert_eq!(desc.stage_flags, FLAG_ALL_STRATOSPHERIC_HAPS_STAGES);
        assert_eq!(desc.platform_architecture, platform);
        assert_eq!(desc.stratospheric_epoch, epoch);
        assert_eq!(desc.active_beam_cells, 64);
        assert_eq!(desc.blos_throughput_mbps, 2_400);
        assert_eq!(desc.mrc_combined_snr_cb, 225);
        assert_eq!(desc.multipath_fading_margin_cb, 140);
        assert_eq!(desc.station_altitude_meters, 20_500);
        assert!(desc.execution_latency_ns <= MAX_STRATOSPHERIC_HAPS_LATENCY_NS);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), STRATOSPHERIC_HAPS_WIRE_LEN);
        let decoded = StratosphericHapsDescriptor::from_wire_bytes(&wire).expect("decode");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac().is_ok());
    }
}

#[test]
fn integration_stage128_stratospheric_haps_16_point_tamper_matrix() {
    let haps = HgeiV3([0xC3u8; 32]);
    let terminal = HgeiV3([0xC4u8; 32]);
    let mut engine =
        StratosphericHapsEngine::new(haps, terminal, [0x77u8; 32]).expect("engine init");

    let ephem_root = engine
        .execute_step1_stabilize_stratospheric_station(
            PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
            &build_waypoints(6),
        )
        .expect("step 1");
    let mrc_digest = engine
        .execute_step2_combine_troposcatter_diversity(&build_branches(4))
        .expect("step 2");
    let desc = engine
        .execute_step3_latch_stratospheric_mesh_state(
            1,
            PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
            64,
            2_400,
            225,
            140,
            20_500,
            ephem_root,
            mrc_digest,
        )
        .expect("step 3");

    let valid_wire = desc.to_wire_bytes();

    // 1. Magic byte tamper [0]
    let mut t = valid_wire;
    t[0] ^= 0x01;
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::InvalidMagic(_))
    ));

    // 2. Version tamper [4]
    let mut t = valid_wire;
    t[4] = 99;
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::UnsupportedVersion(99))
    ));

    // 3. Stage flags tamper [5]
    let mut t = valid_wire;
    t[5] = 0x03;
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::InvalidStageFlags(0x03))
    ));

    // 4. Unsupported platform architecture [6..8]
    let mut t = valid_wire;
    t[6..8].copy_from_slice(&0u16.to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::UnsupportedPlatformArchitecture(0))
    ));

    // 5. Zero stratospheric epoch [8..12]
    let mut t = valid_wire;
    t[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::InvalidEpochProgression { .. })
    ));

    // 6. Zero active beam cells [12..16]
    let mut t = valid_wire;
    t[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::ZeroActiveBeamCells)
    ));

    // 7. Zero BLOS throughput [16..20]
    let mut t = valid_wire;
    t[16..20].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::ZeroBlosThroughput)
    ));

    // 8. Insufficient MRC combined SNR [20..22]
    let mut t = valid_wire;
    t[20..22].copy_from_slice(&(MIN_MRC_COMBINED_SNR_CB - 1).to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::InsufficientMrcCombinedSnr { .. })
    ));

    // 9. Excessive multipath fading margin [22..24]
    let mut t = valid_wire;
    t[22..24].copy_from_slice(&(MAX_MULTIPATH_FADING_MARGIN_CB + 1).to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::ExcessiveMultipathFadingMargin { .. })
    ));

    // 10. Low stratospheric altitude [24..28]
    let mut t = valid_wire;
    t[24..28].copy_from_slice(&(MIN_STRATOSPHERIC_ALTITUDE_M - 1).to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::OutOfBoundsStratosphericAltitude { .. })
    ));

    // 11. High stratospheric altitude [24..28]
    let mut t = valid_wire;
    t[24..28].copy_from_slice(&(MAX_STRATOSPHERIC_ALTITUDE_M + 1).to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::OutOfBoundsStratosphericAltitude { .. })
    ));

    // 12. Latency SLO exceeded [28..36]
    let mut t = valid_wire;
    t[28..36].copy_from_slice(&(MAX_STRATOSPHERIC_HAPS_LATENCY_NS + 1).to_le_bytes());
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::LatencySloExceeded { .. })
    ));

    // 13. Identical HAPS/terminal HGEI [68..100]
    let mut t = valid_wire;
    t[68..100].copy_from_slice(&haps.0);
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::IdenticalEndpoints)
    ));

    // 14. Non-zero reserved padding [196..208]
    let mut t = valid_wire;
    t[200] = 0xAA;
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::NonZeroReservedPadding)
    ));

    // 15. Corrupted station ephemeris root [105] without MAC update
    let mut t = valid_wire;
    t[105] ^= 0x55;
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::MacVerificationFailed)
    ));

    // 16. Keyed BLAKE3 MAC tamper [208..240]
    let mut t = valid_wire;
    t[239] ^= 0xFF;
    assert!(matches!(
        StratosphericHapsDescriptor::from_wire_bytes(&t),
        Err(StratosphericHapsError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage128_stratospheric_haps_latency_slo_and_regression_enforcement() {
    let same = HgeiV3([0x99u8; 32]);
    assert!(matches!(
        StratosphericHapsEngine::new(same, same, [0u8; 32]),
        Err(StratosphericHapsError::IdenticalEndpoints)
    ));

    let haps = HgeiV3([0xC5u8; 32]);
    let terminal = HgeiV3([0xC6u8; 32]);
    let mut engine = StratosphericHapsEngine::new(haps, terminal, [0x88u8; 32]).unwrap();

    assert!(matches!(
        engine.execute_step1_stabilize_stratospheric_station(
            PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
            &[]
        ),
        Err(StratosphericHapsError::EmptyStationWaypoints)
    ));
    assert!(matches!(
        engine.execute_step2_combine_troposcatter_diversity(&[]),
        Err(StratosphericHapsError::EmptyDiversityBranches)
    ));

    let mut low_solar = build_waypoints(2);
    low_solar[0].solar_battery_reserve_permille = MIN_SOLAR_RESERVE_PERMILLE - 1;
    assert!(matches!(
        engine.execute_step1_stabilize_stratospheric_station(
            PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
            &low_solar
        ),
        Err(StratosphericHapsError::InsufficientSolarBatteryReserve { .. })
    ));

    let ephem_root = engine
        .execute_step1_stabilize_stratospheric_station(
            PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
            &build_waypoints(4),
        )
        .unwrap();
    let mrc_digest = engine
        .execute_step2_combine_troposcatter_diversity(&build_branches(4))
        .unwrap();

    let desc = engine
        .execute_step3_latch_stratospheric_mesh_state(
            5,
            PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
            64,
            2_400,
            225,
            140,
            20_500,
            ephem_root,
            mrc_digest,
        )
        .unwrap();
    assert!(desc.execution_latency_ns <= MAX_STRATOSPHERIC_HAPS_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_latch_stratospheric_mesh_state(
            4,
            PLATFORM_SOLAR_STRATOSPHERIC_GLIDER,
            64,
            2_400,
            225,
            140,
            20_500,
            ephem_root,
            mrc_digest,
        ),
        Err(StratosphericHapsError::InvalidEpochProgression {
            previous: 5,
            attempted: 4
        })
    ));
}
