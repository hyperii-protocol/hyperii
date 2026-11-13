#![forbid(unsafe_code)]
//! Integration tests for Stage 162: Micro-Kelvin Superconducting Kinetic Inductance Traveling-Wave Josephson Parametric Converter (JPC) Frequency-Multiplexed Mesh Engine.

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    make_test_jpc_node, JosephsonParametricConverterDescriptor, JosephsonParametricConverterEngine,
    JosephsonParametricConverterError, JpcChannelCalibrationEntry, JpcParametricTelemetryEntry,
    FLAG_ALL_JPC_STAGES, JOSEPHSON_PARAMETRIC_CONVERTER_MAGIC,
    JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN, MAX_ADDED_NOISE_MILLIPHOTONS, MAX_IDLER_FREQUENCY_MHZ,
    MAX_INSTANTANEOUS_BANDWIDTH_MHZ, MAX_JPC_CHANNELS, MAX_JPC_LATENCY_NS, MAX_PARAMETRIC_GAIN_CB,
    MAX_SATURATION_POWER_DBM_NEG, MAX_SIGNAL_FREQUENCY_MHZ, MIN_ADDED_NOISE_MILLIPHOTONS,
    MIN_IDLER_FREQUENCY_MHZ, MIN_INSTANTANEOUS_BANDWIDTH_MHZ, MIN_JPC_CHANNELS,
    MIN_PARAMETRIC_GAIN_CB, MIN_SATURATION_POWER_DBM_NEG, MIN_SIGNAL_FREQUENCY_MHZ,
    PROFILE_FREQUENCY_MULTIPLEXED_KINETIC_INDUCTANCE, PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
    PROFILE_NON_RECIPROCAL_FOUR_WAVE_PARAMETRIC_CONVERTER,
    PROFILE_TRAVELING_WAVE_SNAIL_PARAMETRIC_CONVERTER,
};
use std::time::Instant;

fn sample_channel_entries(count: usize) -> Vec<JpcChannelCalibrationEntry> {
    (0..count)
        .map(|i| JpcChannelCalibrationEntry {
            channel_index: i as u32,
            signal_frequency_mhz: 5_000 + ((i as u32 % 30) * 150), // 5.0 to 9.5 GHz
            idler_frequency_mhz: 7_000 + ((i as u32 % 25) * 120),  // 7.0 to 10.0 GHz
            pump_power_dbm_neg: 85 + ((i as u32 % 15) * 2),
            calibration_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<JpcParametricTelemetryEntry> {
    (0..count)
        .map(|i| JpcParametricTelemetryEntry {
            sample_index: i as u32,
            parametric_gain_cb: 220 + ((i as u32 % 20) * 4), // 22.0 to 30.0 dB
            instantaneous_bandwidth_mhz: 150 + ((i as u32 % 20) * 20), // 150 to 550 MHz
            saturation_power_dbm_neg: 105 + (i as u32 % 15), // -105 to -120 dBm
            added_noise_milliphotons: 700 + ((i as u32 % 20) * 25), // 0.70 to 1.20 photons
        })
        .collect()
}

#[test]
fn integration_stage162_josephson_parametric_converter_lifecycle() {
    let master = make_test_jpc_node(0x71);
    let target = make_test_jpc_node(0x72);
    let seed_key = [0xD3u8; 32];
    let engine = JosephsonParametricConverterEngine::new(&seed_key);

    let profiles = [
        PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
        PROFILE_TRAVELING_WAVE_SNAIL_PARAMETRIC_CONVERTER,
        PROFILE_FREQUENCY_MULTIPLEXED_KINETIC_INDUCTANCE,
        PROFILE_NON_RECIPROCAL_FOUR_WAVE_PARAMETRIC_CONVERTER,
    ];

    let mut prev_root = [0xC1u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_channel_entries(48);
        let telemetry = sample_telemetry_readings(48);

        let t0 = Instant::now();
        let desc = engine
            .execute_full_jpc_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &telemetry,
                &master,
                &target,
                &prev_root,
            )
            .expect("Full JPC lifecycle must succeed");
        let elapsed = t0.elapsed();

        assert!(
            elapsed.as_nanos() < MAX_JPC_LATENCY_NS as u128,
            "Execution latency must remain within 10.0 ms budget"
        );

        assert_eq!(desc.magic, JOSEPHSON_PARAMETRIC_CONVERTER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_JPC_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.multiplex_channels, 48);
        assert_eq!(desc.tx_master_hgei, master);
        assert_eq!(desc.rx_target_hgei, target);

        assert!(desc.signal_frequency_mhz >= MIN_SIGNAL_FREQUENCY_MHZ);
        assert!(desc.signal_frequency_mhz <= MAX_SIGNAL_FREQUENCY_MHZ);
        assert!(desc.idler_frequency_mhz >= MIN_IDLER_FREQUENCY_MHZ);
        assert!(desc.idler_frequency_mhz <= MAX_IDLER_FREQUENCY_MHZ);
        assert!(desc.parametric_gain_cb >= MIN_PARAMETRIC_GAIN_CB);
        assert!(desc.parametric_gain_cb <= MAX_PARAMETRIC_GAIN_CB);
        assert!(desc.instantaneous_bandwidth_mhz >= MIN_INSTANTANEOUS_BANDWIDTH_MHZ);
        assert!(desc.instantaneous_bandwidth_mhz <= MAX_INSTANTANEOUS_BANDWIDTH_MHZ);
        assert!(desc.saturation_power_dbm_neg >= MIN_SATURATION_POWER_DBM_NEG);
        assert!(desc.saturation_power_dbm_neg <= MAX_SATURATION_POWER_DBM_NEG);
        assert!(desc.added_noise_milliphotons >= MIN_ADDED_NOISE_MILLIPHOTONS);
        assert!(desc.added_noise_milliphotons <= MAX_ADDED_NOISE_MILLIPHOTONS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN);

        let recovered = JosephsonParametricConverterDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire deserialization and MAC verification must succeed");
        assert_eq!(desc, recovered);

        prev_root = desc.latched_post_jpc_state_root;
    }
}

#[test]
fn integration_stage162_josephson_parametric_converter_16_point_tamper_matrix() {
    let master = make_test_jpc_node(0x85);
    let target = make_test_jpc_node(0x86);
    let seed_key = [0xE5u8; 32];
    let engine = JosephsonParametricConverterEngine::new(&seed_key);

    let cals = sample_channel_entries(32);
    let telemetry = sample_telemetry_readings(32);
    let prev_root = [0xB2u8; 32];

    let desc = engine
        .execute_full_jpc_lifecycle(
            10,
            11,
            PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
            &cals,
            &telemetry,
            &master,
            &target,
            &prev_root,
        )
        .expect("Base lifecycle execution should succeed");

    let canonical_wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // magic
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // multiplex_channels
        16,  // signal_frequency_mhz
        20,  // idler_frequency_mhz
        24,  // parametric_gain_cb
        28,  // instantaneous_bandwidth_mhz
        32,  // saturation_power_dbm_neg
        36,  // added_noise_milliphotons
        48,  // tx_master_hgei
        80,  // rx_target_hgei
        112, // channels_merkle_root
        176, // latched_post_jpc_state_root
    ];

    for &offset in &tamper_offsets {
        let mut tampered = canonical_wire;
        tampered[offset] ^= 0x7F;

        let result =
            JosephsonParametricConverterDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            result.is_err(),
            "Tampering at wire byte offset {} must be rejected, but succeeded",
            offset
        );
    }

    // Tampering MAC directly must yield MacVerificationFailed
    let mut tampered_mac = canonical_wire;
    tampered_mac[230] ^= 0xAA;
    assert_eq!(
        JosephsonParametricConverterDescriptor::from_bytes(&tampered_mac, engine.mac_key()),
        Err(JosephsonParametricConverterError::MacVerificationFailed)
    );
}

#[test]
fn integration_stage162_josephson_parametric_converter_edge_cases_and_conformance() {
    let master = make_test_jpc_node(0x91);
    let target = make_test_jpc_node(0x92);
    let seed_key = [0xF6u8; 32];
    let engine = JosephsonParametricConverterEngine::new(&seed_key);

    let cals = sample_channel_entries(20);
    let telemetry = sample_telemetry_readings(20);
    let prev_root = [0xA5u8; 32];

    assert_eq!(MIN_JPC_CHANNELS, 16);
    assert_eq!(MAX_JPC_CHANNELS, 4096);

    // Non-monotonic epoch check
    let res_epoch = engine.execute_full_jpc_lifecycle(
        20,
        20,
        PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
        &cals,
        &telemetry,
        &master,
        &target,
        &prev_root,
    );
    assert!(matches!(
        res_epoch,
        Err(JosephsonParametricConverterError::NonMonotonicEpoch { .. })
    ));

    // Endpoint collision check
    let res_coll = engine.execute_full_jpc_lifecycle(
        20,
        21,
        PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
        &cals,
        &telemetry,
        &master,
        &master,
        &prev_root,
    );
    assert!(matches!(
        res_coll,
        Err(JosephsonParametricConverterError::EndpointCollision(_))
    ));

    // Channel count bounds underflow (< 16)
    let small_cals = sample_channel_entries(12);
    let res_small = engine.execute_full_jpc_lifecycle(
        20,
        21,
        PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
        &small_cals,
        &telemetry,
        &master,
        &target,
        &prev_root,
    );
    assert!(matches!(
        res_small,
        Err(JosephsonParametricConverterError::InvalidChannelCount { .. })
    ));

    // Unknown profile check
    let res_prof = engine
        .execute_full_jpc_lifecycle(20, 21, 88, &cals, &telemetry, &master, &target, &prev_root);
    assert!(matches!(
        res_prof,
        Err(JosephsonParametricConverterError::UnknownProfile(88))
    ));

    // Merkle root deterministic verification
    let root1 = JosephsonParametricConverterEngine::compute_channels_merkle_root(&cals);
    let root2 = JosephsonParametricConverterEngine::compute_channels_merkle_root(&cals);
    assert_eq!(root1, root2);
    assert_ne!(root1, [0u8; 32]);

    // Check blake3 hash utility
    let hash_test = blake3_hash(b"JPC_MERKLE_TEST");
    assert_ne!(hash_test, [0u8; 32]);
}
