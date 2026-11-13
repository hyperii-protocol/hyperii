#![forbid(unsafe_code)]
//! Integration tests for Stage 159: Micro-Toroid Whispering-Gallery-Mode (WGM) Resonator Single-Photon Quantum Nonlinearity & Cavity QED Mesh Engine.

use hyperii_crypto::{
    blake3_hash, make_test_wgm_node, CavityQedTelemetryEntry, WgmCavityQedDescriptor,
    WgmCavityQedEngine, WgmCavityQedError, WgmResonatorCalibrationEntry, DOMAIN_WGM_CAVITY_QED,
    FLAG_ALL_WGM_STAGES, MAX_WGM_LATENCY_NS, MIN_CAVITY_DECAY_RATE_KAPPA_MHZ,
    MIN_COUPLING_COOPERATIVITY_C_X100, MIN_EMITTER_COUPLING_RATE_G_MHZ,
    MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE, MIN_QUALITY_FACTOR_Q_MILLION, MIN_WGM_WAVELENGTH_PM,
    PROFILE_CRYSTALLINE_MGF2_ULTRA_HIGH_Q, PROFILE_DIAMOND_MICRODISK_COLOR_CENTER,
    PROFILE_SILICA_MICROTOROID_TAPERED_FIBER, PROFILE_SILICON_NITRIDE_INTEGRATED_RING,
    WGM_CAVITY_QED_MAGIC, WGM_CAVITY_QED_VERSION, WGM_CAVITY_QED_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<WgmResonatorCalibrationEntry> {
    (0..count)
        .map(|i| WgmResonatorCalibrationEntry {
            resonator_index: i as u32,
            quality_factor_q_million: 200 + ((i as u32 % 50) * 10), // 200M to 700M
            optical_wavelength_pm: 1_550_000 + ((i as u32 % 20) * 50),
            coupling_gap_nm: 200 + ((i as u32 % 30) * 15),
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<CavityQedTelemetryEntry> {
    (0..count)
        .map(|i| CavityQedTelemetryEntry {
            resonator_index: i as u32,
            cooperativity_c_x100: 3_000 + ((i as u32 % 25) * 80), // C = 30.00 to 50.00
            photon_blockade_fidelity_permille: 960 + (i as u32 % 30), // 96.0% to 99.0%
            cavity_decay_rate_kappa_mhz: 30 + ((i as u32 % 10) * 5),
            emitter_coupling_rate_g_mhz: 150 + ((i as u32 % 15) * 10),
        })
        .collect()
}

#[test]
fn integration_stage159_wgm_cavity_qed_lifecycle() {
    let alice = make_test_wgm_node(0x31);
    let bob = make_test_wgm_node(0x32);
    let seed_key = [0x9Fu8; 32];
    let engine = WgmCavityQedEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_telemetry_readings(32);
    let prev_state_root = [0xC1u8; 32];

    let t0 = Instant::now();
    let desc = engine
        .execute_full_wgm_lifecycle(
            1,
            2,
            PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
            &cals,
            &readings,
            &alice,
            &bob,
            &prev_state_root,
        )
        .expect("Full WGM cavity QED lifecycle must succeed");
    let elapsed = t0.elapsed();

    assert!(
        elapsed.as_nanos() < MAX_WGM_LATENCY_NS as u128,
        "Lifecycle execution latency must be within 10.0 ms budget"
    );

    assert_eq!(desc.magic, WGM_CAVITY_QED_MAGIC);
    assert_eq!(desc.version, WGM_CAVITY_QED_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_WGM_STAGES);
    assert_eq!(desc.profile_id, PROFILE_SILICA_MICROTOROID_TAPERED_FIBER);
    assert_eq!(desc.epoch, 2);
    assert_eq!(desc.wgm_resonators, 32);
    assert_eq!(desc.tx_master_hgei, alice);
    assert_eq!(desc.rx_target_hgei, bob);

    assert!(desc.quality_factor_q_million >= MIN_QUALITY_FACTOR_Q_MILLION);
    assert!(desc.optical_wavelength_pm >= MIN_WGM_WAVELENGTH_PM);
    assert!(desc.coupling_cooperativity_c_x100 >= MIN_COUPLING_COOPERATIVITY_C_X100);
    assert!(desc.photon_blockade_fidelity_permille >= MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE);
    assert!(desc.cavity_decay_rate_kappa_mhz >= MIN_CAVITY_DECAY_RATE_KAPPA_MHZ);
    assert!(desc.emitter_coupling_rate_g_mhz >= MIN_EMITTER_COUPLING_RATE_G_MHZ);

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WGM_CAVITY_QED_WIRE_LEN);

    let recovered = WgmCavityQedDescriptor::from_bytes(&wire, engine.mac_key())
        .expect("Wire deserialization and authentication must succeed");
    assert_eq!(desc, recovered);
}

#[test]
fn integration_stage159_wgm_cavity_qed_16_point_tamper_matrix() {
    let alice = make_test_wgm_node(0x41);
    let bob = make_test_wgm_node(0x42);
    let seed_key = [0xA5u8; 32];
    let engine = WgmCavityQedEngine::new(&seed_key);

    let cals = sample_calibration_entries(24);
    let readings = sample_telemetry_readings(24);
    let prev_root = [0xD2u8; 32];

    let desc = engine
        .execute_full_wgm_lifecycle(
            3,
            4,
            PROFILE_CRYSTALLINE_MGF2_ULTRA_HIGH_Q,
            &cals,
            &readings,
            &alice,
            &bob,
            &prev_root,
        )
        .expect("Lifecycle must succeed");

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), 240);

    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 48, 112, 210];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x3C;
        let result = WgmCavityQedDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            result.is_err(),
            "Tampering at byte offset {} must be caught and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage159_wgm_cavity_qed_performance_and_edge_cases() {
    let alice = make_test_wgm_node(0x51);
    let bob = make_test_wgm_node(0x52);
    let seed_key = [0xB3u8; 32];
    let engine = WgmCavityQedEngine::new(&seed_key);
    let prev_root = [0xE3u8; 32];

    // 1. Min boundary (16 resonators)
    let min_cals = sample_calibration_entries(16);
    let min_readings = sample_telemetry_readings(16);
    let min_desc = engine.execute_full_wgm_lifecycle(
        10,
        11,
        PROFILE_SILICON_NITRIDE_INTEGRATED_RING,
        &min_cals,
        &min_readings,
        &alice,
        &bob,
        &prev_root,
    );
    assert!(
        min_desc.is_ok(),
        "Min boundary of 16 resonators must succeed"
    );

    // 2. Max boundary (4096 resonators)
    let max_cals = sample_calibration_entries(4096);
    let max_readings = sample_telemetry_readings(4096);
    let max_desc = engine.execute_full_wgm_lifecycle(
        11,
        12,
        PROFILE_DIAMOND_MICRODISK_COLOR_CENTER,
        &max_cals,
        &max_readings,
        &alice,
        &bob,
        &prev_root,
    );
    assert!(
        max_desc.is_ok(),
        "Max boundary of 4096 resonators must succeed"
    );

    // 3. Unknown profile (99)
    let err_profile = engine.execute_full_wgm_lifecycle(
        1,
        2,
        99,
        &min_cals,
        &min_readings,
        &alice,
        &bob,
        &prev_root,
    );
    assert_eq!(err_profile, Err(WgmCavityQedError::UnknownProfile(99)));

    // 4. Stale epoch (offered <= previous)
    let err_epoch = engine.execute_full_wgm_lifecycle(
        5,
        4,
        PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
        &min_cals,
        &min_readings,
        &alice,
        &bob,
        &prev_root,
    );
    assert_eq!(
        err_epoch,
        Err(WgmCavityQedError::NonMonotonicEpoch {
            previous: 5,
            offered: 4
        })
    );

    // 5. Endpoint collision (Alice == Bob)
    let err_collision = engine.execute_full_wgm_lifecycle(
        1,
        2,
        PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
        &min_cals,
        &min_readings,
        &alice,
        &alice,
        &prev_root,
    );
    assert_eq!(
        err_collision,
        Err(WgmCavityQedError::EndpointCollision(alice))
    );

    // 6. Wrong MAC key rejection
    let good_desc = min_desc.unwrap();
    let wire = good_desc.to_bytes();
    let wrong_key = [0x55u8; 32];
    let bad_mac = WgmCavityQedDescriptor::from_bytes(&wire, &wrong_key);
    assert_eq!(bad_mac, Err(WgmCavityQedError::MacVerificationFailed));

    // 7. Wire truncation rejection
    let short_wire = &wire[0..200];
    let bad_len = WgmCavityQedDescriptor::from_bytes(short_wire, engine.mac_key());
    assert_eq!(bad_len, Err(WgmCavityQedError::InvalidWireLength(200)));

    // 8. Single leaf Merkle tree verification
    let single_cal = sample_calibration_entries(1);
    let single_root = WgmCavityQedEngine::compute_wgm_resonators_merkle_root(&single_cal);
    let mut expected_leaf = [0u8; 16];
    expected_leaf[0..4].copy_from_slice(&single_cal[0].resonator_index.to_le_bytes());
    expected_leaf[4..8].copy_from_slice(&single_cal[0].quality_factor_q_million.to_le_bytes());
    expected_leaf[8..12].copy_from_slice(&single_cal[0].optical_wavelength_pm.to_le_bytes());
    expected_leaf[12..16].copy_from_slice(&single_cal[0].coupling_gap_nm.to_le_bytes());

    let mut buf = Vec::with_capacity(DOMAIN_WGM_CAVITY_QED.len() + 16);
    buf.extend_from_slice(DOMAIN_WGM_CAVITY_QED);
    buf.extend_from_slice(&expected_leaf);
    let expected_root = blake3_hash(&buf);

    assert_eq!(single_root, expected_root);
}
