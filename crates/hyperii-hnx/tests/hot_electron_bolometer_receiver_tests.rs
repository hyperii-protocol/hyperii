#![forbid(unsafe_code)]
//! Integration tests for Stage 168: Cryogenic Superconducting Nanowire Hot-Electron Bolometer (HEB) Sub-THz Quantum Heterodyne Receiver Mesh Engine.

use std::time::Instant;

use hyperii_hnx::{
    make_test_heb_node, HebChannelCalibrationEntry, HebNoiseTelemetryEntry,
    HotElectronBolometerDescriptor, HotElectronBolometerEngine, HotElectronBolometerError,
    FLAG_ALL_HEB_STAGES, HOT_ELECTRON_BOLOMETER_MAGIC, HOT_ELECTRON_BOLOMETER_WIRE_LEN,
    MAX_HEB_LATENCY_NS, MIN_HEB_RECEIVER_CHANNELS, MIN_HEB_RF_CARRIER_GHZ,
    PROFILE_DIFFUSION_COOLED_ALUMINUM_SUB_THZ_HEB,
    PROFILE_FREQUENCY_MULTIPLEXED_FOCAL_PLANE_HEB_ARRAY,
    PROFILE_QUANTUM_LIMITED_TERAHERTZ_HETERODYNE_SPECTROMETER,
    PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
};

fn sample_calibrations(count: usize) -> Vec<HebChannelCalibrationEntry> {
    (0..count)
        .map(|i| HebChannelCalibrationEntry {
            channel_index: i as u32,
            rf_carrier_frequency_ghz: 1_200 + ((i as u32 % 20) * 50),
            lo_pump_power_nw: 200 + ((i as u32 % 15) * 10),
            bridge_resistance_ohms: 70 + ((i as u32 % 10) * 2),
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<HebNoiseTelemetryEntry> {
    (0..count)
        .map(|i| HebNoiseTelemetryEntry {
            channel_index: i as u32,
            if_bandwidth_mhz: 3_800 + ((i as u32 % 15) * 50),
            noise_temperature_k: 800 + ((i as u32 % 10) * 15),
            operating_temp_mk: 4_000 + ((i as u32 % 10) * 50),
            heterodyne_fidelity_permille: 955 + ((i as u32 % 10) * 3),
        })
        .collect()
}

#[test]
fn integration_stage168_heb_lifecycle() {
    let source_node = make_test_heb_node(0x13);
    let target_node = make_test_heb_node(0x24);

    let seed_key = [0x70u8; 32];
    let engine = HotElectronBolometerEngine::new(&seed_key);

    let profiles = [
        PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
        PROFILE_DIFFUSION_COOLED_ALUMINUM_SUB_THZ_HEB,
        PROFILE_FREQUENCY_MULTIPLEXED_FOCAL_PLANE_HEB_ARRAY,
        PROFILE_QUANTUM_LIMITED_TERAHERTZ_HETERODYNE_SPECTROMETER,
    ];

    let mut prev_root = [0x5Cu8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibrations(32);
        let (merkle, mean_rf, mean_lo) = engine
            .execute_step1_calibrate_heb_channels(profile, &cals)
            .expect("Step 1 must succeed");
        assert_ne!(merkle, [0u8; 32]);

        let telemetry = sample_telemetry(32);
        let (digest, mean_bw, mean_noise, mean_temp, mean_fid) = engine
            .execute_step2_measure_noise_and_bandwidth(&telemetry)
            .expect("Step 2 must succeed");
        assert_ne!(digest, [0u8; 32]);

        let start_time = Instant::now();
        let desc = engine
            .execute_step3_verify_heb_state_and_latch(
                epoch - 1,
                epoch,
                profile,
                source_node,
                target_node,
                32,
                mean_rf,
                mean_lo,
                mean_bw,
                mean_noise,
                mean_temp,
                mean_fid,
                merkle,
                digest,
                prev_root,
                start_time,
            )
            .expect("Step 3 must succeed");

        assert_eq!(desc.magic, HOT_ELECTRON_BOLOMETER_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.flags, FLAG_ALL_HEB_STAGES);
        assert!(desc.execution_latency_ns <= MAX_HEB_LATENCY_NS);

        let wire_bytes = desc.to_bytes();
        assert_eq!(wire_bytes.len(), HOT_ELECTRON_BOLOMETER_WIRE_LEN);

        let parsed = HotElectronBolometerDescriptor::from_bytes(&wire_bytes, engine.mac_key())
            .expect("Wire roundtrip must succeed");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_state_root;
    }
}

#[test]
fn integration_stage168_heb_16_point_tamper_matrix() {
    let source_node = make_test_heb_node(0x35);
    let target_node = make_test_heb_node(0x46);

    let seed_key = [0x80u8; 32];
    let engine = HotElectronBolometerEngine::new(&seed_key);

    let cals = sample_calibrations(16);
    let (merkle, rf, lo) = engine
        .execute_step1_calibrate_heb_channels(PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB, &cals)
        .unwrap();

    let telemetry = sample_telemetry(16);
    let (digest, bw, noise, temp, fid) = engine
        .execute_step2_measure_noise_and_bandwidth(&telemetry)
        .unwrap();

    let desc = engine
        .execute_step3_verify_heb_state_and_latch(
            1,
            2,
            PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
            source_node,
            target_node,
            16,
            rf,
            lo,
            bw,
            noise,
            temp,
            fid,
            merkle,
            digest,
            [0x66u8; 32],
            Instant::now(),
        )
        .unwrap();

    let canonical = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic [0..4]
        4,   // Version
        5,   // Flags
        6,   // Profile ID [6..8]
        8,   // Epoch [8..12]
        12,  // Receiver channels [12..16]
        16,  // RF carrier frequency [16..20]
        20,  // LO pump power [20..24]
        24,  // IF bandwidth [24..28]
        28,  // Noise temp [28..32]
        32,  // Operating temp [32..36]
        36,  // Heterodyne fidelity [36..40]
        48,  // Tx master identity [48..80]
        80,  // Rx target identity [80..112]
        112, // Merkle root [112..144]
        176, // State root [176..208]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical;
        corrupted[offset] ^= 0xAA;
        assert!(
            HotElectronBolometerDescriptor::from_bytes(&corrupted, engine.mac_key()).is_err(),
            "Tamper offset {} must be caught and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage168_heb_edge_cases_and_conformance() {
    let source_node = make_test_heb_node(0x57);
    let target_node = make_test_heb_node(0x68);

    let seed_key = [0x91u8; 32];
    let engine = HotElectronBolometerEngine::new(&seed_key);

    // 1. Boundary check: Minimum receiver channels
    let min_cals = sample_calibrations(MIN_HEB_RECEIVER_CHANNELS as usize);
    let (min_merkle, _, _) = engine
        .execute_step1_calibrate_heb_channels(PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB, &min_cals)
        .expect("Min receiver channels must be valid");
    assert_ne!(min_merkle, [0u8; 32]);

    // 2. Reject unknown profile
    assert!(matches!(
        engine.execute_step1_calibrate_heb_channels(999, &min_cals),
        Err(HotElectronBolometerError::UnknownProfile(999))
    ));

    // 3. Reject below min RF carrier frequency (< 100 GHz)
    let invalid_cals = vec![
        HebChannelCalibrationEntry {
            channel_index: 0,
            rf_carrier_frequency_ghz: MIN_HEB_RF_CARRIER_GHZ - 1,
            lo_pump_power_nw: 200,
            bridge_resistance_ohms: 75,
        };
        1
    ];
    assert!(matches!(
        engine.execute_step1_calibrate_heb_channels(
            PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
            &invalid_cals
        ),
        Err(HotElectronBolometerError::InvalidRfCarrierFrequency { .. })
    ));

    // 4. Reject endpoint collision
    let telemetry = sample_telemetry(1);
    let (digest, bw, noise, temp, fid) = engine
        .execute_step2_measure_noise_and_bandwidth(&telemetry)
        .unwrap();

    assert!(matches!(
        engine.execute_step3_verify_heb_state_and_latch(
            1,
            2,
            PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
            source_node,
            source_node, // Same node
            1,
            1_400,
            250,
            bw,
            noise,
            temp,
            fid,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(HotElectronBolometerError::EndpointCollision(_))
    ));

    // 5. Reject non-monotonic epoch
    assert!(matches!(
        engine.execute_step3_verify_heb_state_and_latch(
            10,
            9, // Non-monotonic
            PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
            source_node,
            target_node,
            1,
            1_400,
            250,
            bw,
            noise,
            temp,
            fid,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(HotElectronBolometerError::NonMonotonicEpoch { .. })
    ));
}
