#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::uwb_nanoranging::{
    CirLeadingEdgeTapEntry, DsTwrTimestampEntry, UwbNanorangingDescriptor, UwbNanorangingEngine,
    UwbNanorangingError, FLAG_ALL_UWB_NANORANGING_STAGES, PROFILE_CHIRP_SPREAD_SPECTRUM,
    PROFILE_IEEE_802_15_4Z_BPRF, PROFILE_IEEE_802_15_4Z_HPRF, PROFILE_SUB_TERAHERTZ_PULSED,
    UWB_NANORANGING_MAGIC, UWB_NANORANGING_WIRE_LEN,
};
use std::time::{Duration, Instant};

fn make_hgei(tag: u8) -> HgeiV3 {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[15] = tag;
    b[31] = tag;
    HgeiV3(b)
}

fn sample_timestamps(count: usize) -> Vec<DsTwrTimestampEntry> {
    (0..count)
        .map(|i| DsTwrTimestampEntry {
            round_index: i as u16,
            t_round1_picoseconds: 25_000 + (i as u64 * 100),
            t_reply1_picoseconds: 12_000 + (i as u64 * 100),
            t_round2_picoseconds: 25_000 + (i as u64 * 100),
            t_reply2_picoseconds: 12_000 + (i as u64 * 100),
            sts_telemetry_digest: [((i * 13) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_cir_taps(count: usize) -> Vec<CirLeadingEdgeTapEntry> {
    (0..count)
        .map(|i| CirLeadingEdgeTapEntry {
            antenna_channel_index: i as u16,
            leading_edge_amplitude: 800, // 80% ratio
            peak_amplitude: 1000,
            phase_difference_cdeg: ((i as i16) * 1200) - 2400,
            cir_preamble_digest: [((i * 29) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage132_uwb_nanoranging_lifecycle() {
    let initiator = make_hgei(0x11);
    let responder = make_hgei(0x22);
    let mut engine = UwbNanorangingEngine::new(0);

    let timestamps = sample_timestamps(4);
    let cir_taps = sample_cir_taps(3);

    // Epoch 1: IEEE 802.15.4z BPRF STS
    let (desc1, wire1) = engine
        .execute_full_uwb_nanoranging_lifecycle(
            1,
            PROFILE_IEEE_802_15_4Z_BPRF,
            &timestamps,
            &cir_taps,
            3000, // +30.00 deg azimuth
            1000, // +10.00 deg elevation
            4,    // 4 active anchors
            500,  // +0.5 ppm drift
            &initiator,
            &responder,
            &[0x01; 32],
        )
        .expect("epoch 1 UWB nanoranging should succeed");

    assert_eq!(desc1.magic, UWB_NANORANGING_MAGIC);
    assert_eq!(desc1.uwb_epoch, 1);
    assert_eq!(desc1.radio_profile, PROFILE_IEEE_802_15_4Z_BPRF);
    assert_eq!(desc1.stage_flags, FLAG_ALL_UWB_NANORANGING_STAGES);
    assert_eq!(desc1.azimuth_cdeg, 3000);
    assert_eq!(desc1.elevation_cdeg, 1000);
    assert_eq!(desc1.active_anchor_count, 4);
    assert!(desc1.distance_mm > 0);
    let decoded1 = UwbNanorangingDescriptor::from_wire_bytes(&wire1).expect("decode wire1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: IEEE 802.15.4z HPRF Sub-Centimeter
    let timestamps2 = sample_timestamps(6);
    let cir_taps2 = sample_cir_taps(4);
    let (desc2, wire2) = engine
        .execute_full_uwb_nanoranging_lifecycle(
            2,
            PROFILE_IEEE_802_15_4Z_HPRF,
            &timestamps2,
            &cir_taps2,
            -4500, // -45.00 deg azimuth
            2000,  // +20.00 deg elevation
            6,     // 6 active anchors
            -300,  // -0.3 ppm drift
            &initiator,
            &responder,
            &desc1.post_uwb_mesh_state_root,
        )
        .expect("epoch 2 UWB nanoranging should succeed");

    assert_eq!(desc2.uwb_epoch, 2);
    assert_eq!(desc2.radio_profile, PROFILE_IEEE_802_15_4Z_HPRF);
    assert_eq!(desc2.azimuth_cdeg, -4500);
    assert_eq!(desc2.elevation_cdeg, 2000);
    assert_ne!(
        desc1.post_uwb_mesh_state_root,
        desc2.post_uwb_mesh_state_root
    );
    let decoded2 = UwbNanorangingDescriptor::from_wire_bytes(&wire2).expect("decode wire2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: Chirp Spread Spectrum (CSS)
    let timestamps3 = sample_timestamps(4);
    let cir_taps3 = sample_cir_taps(2);
    let (desc3, wire3) = engine
        .execute_full_uwb_nanoranging_lifecycle(
            3,
            PROFILE_CHIRP_SPREAD_SPECTRUM,
            &timestamps3,
            &cir_taps3,
            9000,  // +90.00 deg azimuth
            -1500, // -15.00 deg elevation
            3,     // 3 active anchors
            800,   // +0.8 ppm drift
            &initiator,
            &responder,
            &desc2.post_uwb_mesh_state_root,
        )
        .expect("epoch 3 UWB nanoranging should succeed");

    assert_eq!(desc3.uwb_epoch, 3);
    assert_eq!(desc3.radio_profile, PROFILE_CHIRP_SPREAD_SPECTRUM);
    let decoded3 = UwbNanorangingDescriptor::from_wire_bytes(&wire3).expect("decode wire3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Sub-Terahertz Pulsed Radar
    let timestamps4 = sample_timestamps(8);
    let cir_taps4 = sample_cir_taps(4);
    let (desc4, wire4) = engine
        .execute_full_uwb_nanoranging_lifecycle(
            4,
            PROFILE_SUB_TERAHERTZ_PULSED,
            &timestamps4,
            &cir_taps4,
            -12000, // -120.00 deg azimuth
            -4500,  // -45.00 deg elevation
            8,      // 8 active anchors
            -150,   // -0.15 ppm drift
            &initiator,
            &responder,
            &desc3.post_uwb_mesh_state_root,
        )
        .expect("epoch 4 UWB nanoranging should succeed");

    assert_eq!(desc4.uwb_epoch, 4);
    assert_eq!(desc4.radio_profile, PROFILE_SUB_TERAHERTZ_PULSED);
    assert_ne!(
        desc3.post_uwb_mesh_state_root,
        desc4.post_uwb_mesh_state_root
    );
    let decoded4 = UwbNanorangingDescriptor::from_wire_bytes(&wire4).expect("decode wire4");
    assert_eq!(decoded4, desc4);
}

#[test]
#[allow(clippy::type_complexity)]
fn integration_stage132_uwb_nanoranging_16_point_tamper_matrix() {
    let initiator = make_hgei(0x33);
    let responder = make_hgei(0x44);
    let mut engine = UwbNanorangingEngine::new(0);

    let timestamps = sample_timestamps(2);
    let cir_taps = sample_cir_taps(2);

    let (base_desc, canonical_wire) = engine
        .execute_full_uwb_nanoranging_lifecycle(
            1,
            PROFILE_IEEE_802_15_4Z_BPRF,
            &timestamps,
            &cir_taps,
            4500,
            1500,
            4,
            1000,
            &initiator,
            &responder,
            &[0x55; 32],
        )
        .expect("base descriptor");

    assert_eq!(canonical_wire.len(), UWB_NANORANGING_WIRE_LEN);
    assert_eq!(base_desc.uwb_epoch, 1);

    // 16 distinct tamper vectors
    let tamper_cases: Vec<(&str, Box<dyn Fn(&mut [u8; UWB_NANORANGING_WIRE_LEN])>)> = vec![
        ("01_magic_corrupted", Box::new(|w| w[0] ^= 0xFF)),
        ("02_version_unsupported", Box::new(|w| w[4] = 99)),
        ("03_stage_flags_invalid", Box::new(|w| w[5] = 0x01)),
        (
            "04_radio_profile_unsupported",
            Box::new(|w| {
                w[6] = 0x99;
                w[7] = 0x00;
            }),
        ),
        (
            "05_uwb_epoch_zero",
            Box::new(|w| {
                w[8] = 0;
                w[9] = 0;
                w[10] = 0;
                w[11] = 0;
            }),
        ),
        (
            "06_distance_out_of_bounds",
            Box::new(|w| {
                w[12] = 0;
                w[13] = 0;
                w[14] = 0;
                w[15] = 0; // 0 mm < min 1 mm
            }),
        ),
        (
            "07_azimuth_out_of_bounds",
            Box::new(|w| {
                let out_cdeg: i16 = 25_000; // > 18,000 cdeg
                w[16..18].copy_from_slice(&out_cdeg.to_be_bytes());
            }),
        ),
        (
            "08_elevation_out_of_bounds",
            Box::new(|w| {
                let out_cdeg: i16 = -12_000; // < -9,000 cdeg
                w[18..20].copy_from_slice(&out_cdeg.to_be_bytes());
            }),
        ),
        (
            "09_cir_leading_edge_too_low",
            Box::new(|w| {
                let low_ratio: u16 = 200; // 20% < min 400 permille
                w[20..22].copy_from_slice(&low_ratio.to_be_bytes());
            }),
        ),
        (
            "10_active_anchor_count_zero",
            Box::new(|w| {
                w[22] = 0;
                w[23] = 0;
            }),
        ),
        (
            "11_clock_drift_excessive",
            Box::new(|w| {
                let high_drift: i32 = 60_000; // > 50,000 ppb
                w[24..28].copy_from_slice(&high_drift.to_be_bytes());
            }),
        ),
        (
            "12_execution_latency_slo_exceeded",
            Box::new(|w| {
                let high_lat: u64 = 20_000_000;
                w[28..36].copy_from_slice(&high_lat.to_be_bytes());
            }),
        ),
        ("13_initiator_node_mutated", Box::new(|w| w[40] ^= 0x01)),
        ("14_responder_anchor_mutated", Box::new(|w| w[72] ^= 0x02)),
        ("15_reserved_padding_non_zero", Box::new(|w| w[198] = 0x01)),
        ("16_mac_signature_corrupted", Box::new(|w| w[239] ^= 0xAA)),
    ];

    assert_eq!(tamper_cases.len(), 16);

    for (name, mutator) in tamper_cases {
        let mut corrupted = canonical_wire;
        mutator(&mut corrupted);
        let result = UwbNanorangingDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper vector '{name}' must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage132_uwb_nanoranging_latency_slo_and_regression_enforcement() {
    let initiator = make_hgei(0x55);
    let responder = make_hgei(0x66);
    let mut engine = UwbNanorangingEngine::new(10);

    let timestamps = sample_timestamps(2);
    let cir_taps = sample_cir_taps(2);

    // Monotonic epoch regression rejection
    let err_regress = engine.execute_full_uwb_nanoranging_lifecycle(
        10, // equal to current
        PROFILE_IEEE_802_15_4Z_BPRF,
        &timestamps,
        &cir_taps,
        0,
        0,
        3,
        0,
        &initiator,
        &responder,
        &[0x11; 32],
    );
    assert!(matches!(
        err_regress,
        Err(UwbNanorangingError::InvalidEpochProgression {
            previous: 10,
            attempted: 10
        })
    ));

    // Identical endpoint rejection
    let err_endpoints = engine.execute_full_uwb_nanoranging_lifecycle(
        11,
        PROFILE_IEEE_802_15_4Z_BPRF,
        &timestamps,
        &cir_taps,
        0,
        0,
        3,
        0,
        &initiator,
        &initiator, // identical!
        &[0x11; 32],
    );
    assert_eq!(
        err_endpoints.err(),
        Some(UwbNanorangingError::IdenticalEndpoints)
    );

    // Latency SLO exceeded simulation
    let (root, _tof, dist) = engine
        .execute_step1_process_ds_twr_timestamps(PROFILE_IEEE_802_15_4Z_BPRF, &timestamps)
        .expect("step 1");
    let (spatial_digest, cir_ratio) = engine
        .execute_step2_resolve_spatial_pdoa_aoa(&cir_taps, 0, 0, 0)
        .expect("step 2");

    let simulated_past_instant = Instant::now()
        .checked_sub(Duration::from_millis(15))
        .unwrap_or_else(Instant::now);

    let err_latency = engine.execute_step3_latch_uwb_mesh_state(
        11,
        PROFILE_IEEE_802_15_4Z_BPRF,
        dist,
        0,
        0,
        cir_ratio,
        3,
        0,
        &initiator,
        &responder,
        &[0x11; 32],
        &root,
        &spatial_digest,
        simulated_past_instant,
    );
    assert!(matches!(
        err_latency,
        Err(UwbNanorangingError::LatencySloExceeded { .. })
    ));
}
