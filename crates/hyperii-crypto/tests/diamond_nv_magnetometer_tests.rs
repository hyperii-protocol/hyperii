#![forbid(unsafe_code)]
//! Integration tests for Stage 139: Quantum Diamond Nitrogen-Vacancy (NV) Center Solid-State Magnetometer & Cryo-Free Subsurface Mesh Engine.

use hyperii_crypto::diamond_nv_magnetometer::{
    DiamondNvMagnetometerDescriptor, DiamondNvMagnetometerEngine, DiamondNvMagnetometerError,
    MagneticVectorResolutionEntry, OdmrResonanceSampleRecord, DIAMOND_NV_MAGNETOMETER_MAGIC,
    DIAMOND_NV_MAGNETOMETER_WIRE_LEN, MAX_NV_MAGNETOMETER_LATENCY_NS, MIN_ODMR_SAMPLES,
    PROFILE_ENSEMBLE_PICOTESLA, PROFILE_FIBER_COUPLED_ENDOSCOPIC, PROFILE_PLANAR_DIAMOND_WAFER,
    PROFILE_SINGLE_SPIN_NANOSCALE,
};
use hyperii_crypto::HgeiV3;

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_odmr_records(count: usize) -> Vec<OdmrResonanceSampleRecord> {
    (0..count)
        .map(|i| OdmrResonanceSampleRecord {
            sample_index: i as u32,
            microwave_frequency_mhz: 2_850 + ((i as u32 % 50) * 2),
            photoluminescence_cps: 950_000 - ((i as u32 % 40) * 1_000),
            rf_power_dbm: -15 + (i as i16 % 5),
            sensor_temperature_ck: 29_300 + ((i as u16 % 15) * 10),
            sample_digest: [(((i + 1) * 29) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_vector_resolutions(count: usize) -> Vec<MagneticVectorResolutionEntry> {
    (0..count)
        .map(|i| MagneticVectorResolutionEntry {
            axis_index: (i % 4) as u16,
            field_component_nt: 42_000 + ((i as i32 % 8) * 150),
            zeeman_splitting_khz: 1_180 + ((i as u32 % 10) * 15),
            spin_coherence_t2_us: 180 + ((i as u32 % 6) * 12),
            entry_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage139_diamond_nv_magnetometer_lifecycle() {
    let mut engine = DiamondNvMagnetometerEngine::new(0);
    let probe = make_hgei(0x1C);
    let collector = make_hgei(0x2D);

    let samples = sample_odmr_records(MIN_ODMR_SAMPLES as usize);
    let vector_entries = sample_vector_resolutions(4);

    // Epoch 1: Single spin nanoscale probe
    let (desc1, wire1) = engine
        .execute_full_diamond_nv_magnetometer(
            PROFILE_SINGLE_SPIN_NANOSCALE,
            &samples,
            &vector_entries,
            2_870,
            45_000,
            140,    // 14.0%
            29_500, // 295.00 K
            1,
            &probe.0,
            &collector.0,
        )
        .expect("epoch 1 full lifecycle failed");

    assert_eq!(desc1.magic, DIAMOND_NV_MAGNETOMETER_MAGIC);
    assert_eq!(desc1.magnetometer_epoch, 1);
    assert_eq!(desc1.magnetometer_profile, PROFILE_SINGLE_SPIN_NANOSCALE);
    assert_eq!(desc1.odmr_samples, MIN_ODMR_SAMPLES);
    assert_eq!(desc1.microwave_freq_mhz, 2_870);
    assert_eq!(desc1.magnetic_field_magnitude_nt, 45_000);
    assert_eq!(desc1.odmr_contrast_permille, 140);
    assert_eq!(desc1.operating_temp_ck, 29_500);
    assert_eq!(desc1.probe_sensor_node_hgei, probe.0);
    assert_eq!(desc1.mesh_collector_node_hgei, collector.0);
    assert!(desc1.execution_latency_ns <= MAX_NV_MAGNETOMETER_LATENCY_NS);
    assert_eq!(wire1.len(), DIAMOND_NV_MAGNETOMETER_WIRE_LEN);

    let decoded1 =
        DiamondNvMagnetometerDescriptor::from_wire_bytes(&wire1).expect("decoding epoch 1 failed");
    assert_eq!(desc1, decoded1);
    assert!(decoded1.verify_mac().is_ok());

    // Epoch 2: Ensemble picotesla high-sensitivity sensor
    let (desc2, wire2) = engine
        .execute_full_diamond_nv_magnetometer(
            PROFILE_ENSEMBLE_PICOTESLA,
            &samples,
            &vector_entries,
            2_865,
            52_000,
            180,
            30_000,
            2,
            &probe.0,
            &collector.0,
        )
        .expect("epoch 2 full lifecycle failed");

    assert_eq!(desc2.magnetometer_epoch, 2);
    assert_eq!(desc2.magnetometer_profile, PROFILE_ENSEMBLE_PICOTESLA);
    assert_ne!(
        desc1.latched_post_sensor_state_root,
        desc2.latched_post_sensor_state_root
    );
    assert_eq!(wire2.len(), DIAMOND_NV_MAGNETOMETER_WIRE_LEN);

    let decoded2 =
        DiamondNvMagnetometerDescriptor::from_wire_bytes(&wire2).expect("decoding epoch 2 failed");
    assert_eq!(desc2, decoded2);
    assert!(decoded2.verify_mac().is_ok());

    // Epoch 3: Fiber-coupled endoscopic borehole probe
    let (desc3, wire3) = engine
        .execute_full_diamond_nv_magnetometer(
            PROFILE_FIBER_COUPLED_ENDOSCOPIC,
            &samples,
            &vector_entries,
            2_880,
            60_000,
            110,
            35_000, // 350.00 K (harsh subsurface)
            3,
            &probe.0,
            &collector.0,
        )
        .expect("epoch 3 full lifecycle failed");
    assert_eq!(desc3.magnetometer_epoch, 3);
    assert_eq!(desc3.magnetometer_profile, PROFILE_FIBER_COUPLED_ENDOSCOPIC);
    let decoded3 =
        DiamondNvMagnetometerDescriptor::from_wire_bytes(&wire3).expect("decoding epoch 3 failed");
    assert_eq!(desc3, decoded3);
    assert!(decoded3.verify_mac().is_ok());

    // Epoch 4: Planar diamond wafer widefield array
    let (desc4, wire4) = engine
        .execute_full_diamond_nv_magnetometer(
            PROFILE_PLANAR_DIAMOND_WAFER,
            &samples,
            &vector_entries,
            2_872,
            48_500,
            160,
            29_800,
            4,
            &probe.0,
            &collector.0,
        )
        .expect("epoch 4 full lifecycle failed");
    assert_eq!(desc4.magnetometer_epoch, 4);
    assert_eq!(desc4.magnetometer_profile, PROFILE_PLANAR_DIAMOND_WAFER);
    let decoded4 =
        DiamondNvMagnetometerDescriptor::from_wire_bytes(&wire4).expect("decoding epoch 4 failed");
    assert_eq!(desc4, decoded4);
    assert!(decoded4.verify_mac().is_ok());
}

#[test]
fn integration_stage139_diamond_nv_magnetometer_tamper_matrix() {
    let mut engine = DiamondNvMagnetometerEngine::new(0);
    let probe = make_hgei(0x7A);
    let collector = make_hgei(0x8B);

    let samples = sample_odmr_records(MIN_ODMR_SAMPLES as usize);
    let entries = sample_vector_resolutions(4);

    let (_desc, wire) = engine
        .execute_full_diamond_nv_magnetometer(
            PROFILE_ENSEMBLE_PICOTESLA,
            &samples,
            &entries,
            2_870,
            49_000,
            150,
            29_500,
            1,
            &probe.0,
            &collector.0,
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
        15,  // ODMR samples low byte
        19,  // Microwave freq low byte
        23,  // Field magnitude low byte
        25,  // Contrast low byte
        27,  // Temperature low byte
        37,  // Probe node byte
        69,  // Collector node byte
        105, // ODMR Merkle root byte
        135, // Magnetic vector digest byte
        210, // MAC byte
    ];

    for &idx in &mutation_offsets {
        let mut tampered = wire;
        tampered[idx] ^= 0x7E;
        let res = DiamondNvMagnetometerDescriptor::from_wire_bytes(&tampered);
        assert!(res.is_err(), "Tamper at wire offset {idx} was not rejected");
    }
}

#[test]
fn integration_stage139_diamond_nv_magnetometer_latency_and_regression() {
    let mut engine = DiamondNvMagnetometerEngine::new(5);
    let probe = make_hgei(0x33);
    let collector = make_hgei(0x44);

    let samples = sample_odmr_records(MIN_ODMR_SAMPLES as usize);
    let entries = sample_vector_resolutions(4);

    // Initial valid epoch progression from 5 to 6
    let (desc, _) = engine
        .execute_full_diamond_nv_magnetometer(
            PROFILE_SINGLE_SPIN_NANOSCALE,
            &samples,
            &entries,
            2_870,
            46_000,
            140,
            29_500,
            6,
            &probe.0,
            &collector.0,
        )
        .expect("advance to epoch 6 failed");
    assert!(desc.execution_latency_ns <= MAX_NV_MAGNETOMETER_LATENCY_NS);

    // Regression attempt: try epoch 6 again (stagnant)
    let err_stagnant = engine.execute_step3_latch_magnetometer_state(6, &probe.0, &collector.0);
    assert!(matches!(
        err_stagnant,
        Err(DiamondNvMagnetometerError::NonMonotonicMagnetometerEpoch {
            current: 6,
            next: 6
        })
    ));

    // Regression attempt: try epoch 4 (historical replay)
    let err_regression = engine.execute_step3_latch_magnetometer_state(4, &probe.0, &collector.0);
    assert!(matches!(
        err_regression,
        Err(DiamondNvMagnetometerError::NonMonotonicMagnetometerEpoch {
            current: 6,
            next: 4
        })
    ));

    // Endpoint collision check
    let err_collision = engine.execute_step3_latch_magnetometer_state(7, &probe.0, &probe.0);
    assert!(matches!(
        err_collision,
        Err(DiamondNvMagnetometerError::EndpointCollision(_))
    ));
}
