#![forbid(unsafe_code)]
//! Integration tests for Stage 156: Micro-Kelvin Superconducting Coplanar Waveguide (CPW) Resonator Dielectric Loss Tangent & Two-Level System (TLS) Spectroscopy Mesh Engine.

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    make_test_cpw_node, CpwSegmentCalibrationEntry, CpwTlsSpectroscopyDescriptor,
    CpwTlsSpectroscopyEngine, CpwTlsSpectroscopyError, TlsSpectroscopyTelemetryEntry,
    FLAG_ALL_CPW_STAGES, MAX_CIRCULATING_CENTI_PHOTONS, MAX_CPW_LATENCY_NS, MAX_CPW_SEGMENTS,
    MAX_INTERNAL_Q_THOUSANDS, MAX_MIXING_CHAMBER_TEMP_MK, MAX_RESONANCE_FREQ_MHZ,
    MAX_SATURATION_FIELD_V_PER_M, MAX_TLS_LOSS_TANGENT_SCALED, MIN_CIRCULATING_CENTI_PHOTONS,
    MIN_CPW_SEGMENTS, MIN_INTERNAL_Q_THOUSANDS, MIN_MIXING_CHAMBER_TEMP_MK, MIN_RESONANCE_FREQ_MHZ,
    MIN_SATURATION_FIELD_V_PER_M, MIN_TLS_LOSS_TANGENT_SCALED,
    PROFILE_ALUMINUM_ON_SILICON_TLS_SATURATION, PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
    PROFILE_TANTALUM_ON_SAPPHIRE_COHERENCE_BUS, PROFILE_TITANIUM_NITRIDE_KID_LOW_LOSS,
    SUPERCONDUCTING_CPW_TLS_MAGIC, SUPERCONDUCTING_CPW_TLS_WIRE_LEN,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<CpwSegmentCalibrationEntry> {
    (0..count)
        .map(|i| CpwSegmentCalibrationEntry {
            segment_index: i as u32,
            characteristic_impedance_ohms: 50,
            center_trace_width_um: 12 + ((i as u16 % 8) * 2),
            gap_width_um: 7 + (i as u16 % 4),
            kinetic_inductance_fraction_permille: 40 + ((i as u16 % 15) * 10),
            resonance_freq_mhz: 6_200 + ((i as u32 % 25) * 50),
            internal_q_thousands: 2_500 + ((i as u32 % 20) * 100),
            calibration_digest: [(((i + 1) * 29) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<TlsSpectroscopyTelemetryEntry> {
    (0..count)
        .map(|i| TlsSpectroscopyTelemetryEntry {
            sample_index: i as u32,
            circulating_centi_photons: 150 + ((i as u32 % 25) * 100),
            loss_tangent_scaled: 45 + ((i as u32 % 12) * 5),
            mixing_chamber_temp_mk: 12 + (i as u32 % 8),
            saturation_field_v_per_m: 30 + (i as u32 % 15),
            frequency_shift_khz: -15 + (i as i32 % 30),
            phase_noise_dbc_per_hz: -115 + (i as i16 % 15),
            readout_snr_cb: 380 + (i as u16 % 40),
        })
        .collect()
}

#[test]
fn integration_stage156_cpw_tls_spectroscopy_lifecycle() {
    let resonator_node = make_test_cpw_node(0x16);
    let target_node = make_test_cpw_node(0x26);

    let seed_key = [0x6Cu8; 32];
    let engine = CpwTlsSpectroscopyEngine::new(&seed_key);

    let profiles = [
        PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
        PROFILE_ALUMINUM_ON_SILICON_TLS_SATURATION,
        PROFILE_TITANIUM_NITRIDE_KID_LOW_LOSS,
        PROFILE_TANTALUM_ON_SAPPHIRE_COHERENCE_BUS,
    ];

    let mut prev_root = [0x16u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(36);
        let readings = sample_telemetry_readings(36);

        let desc = engine
            .execute_full_cpw_spectroscopy_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &readings,
                &resonator_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, SUPERCONDUCTING_CPW_TLS_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_CPW_STAGES);
        assert_eq!(desc.cpw_profile, profile);
        assert_eq!(desc.cpw_epoch, epoch);
        assert_eq!(desc.segment_count, 36);
        assert!(desc.segment_count >= MIN_CPW_SEGMENTS);
        assert!(desc.segment_count <= MAX_CPW_SEGMENTS);
        assert!(desc.resonance_freq_mhz >= MIN_RESONANCE_FREQ_MHZ);
        assert!(desc.resonance_freq_mhz <= MAX_RESONANCE_FREQ_MHZ);
        assert!(desc.internal_q_thousands >= MIN_INTERNAL_Q_THOUSANDS);
        assert!(desc.internal_q_thousands <= MAX_INTERNAL_Q_THOUSANDS);
        assert!(desc.loss_tangent_scaled >= MIN_TLS_LOSS_TANGENT_SCALED);
        assert!(desc.loss_tangent_scaled <= MAX_TLS_LOSS_TANGENT_SCALED);
        assert!(desc.circulating_centi_photons >= MIN_CIRCULATING_CENTI_PHOTONS);
        assert!(desc.circulating_centi_photons <= MAX_CIRCULATING_CENTI_PHOTONS);
        assert!(desc.mixing_chamber_temp_mk >= MIN_MIXING_CHAMBER_TEMP_MK);
        assert!(desc.mixing_chamber_temp_mk <= MAX_MIXING_CHAMBER_TEMP_MK);
        assert!(desc.saturation_field_v_per_m >= MIN_SATURATION_FIELD_V_PER_M);
        assert!(desc.saturation_field_v_per_m <= MAX_SATURATION_FIELD_V_PER_M);
        assert!(desc.execution_latency_ns <= MAX_CPW_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), SUPERCONDUCTING_CPW_TLS_WIRE_LEN);

        let parsed = CpwTlsSpectroscopyDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire parsing must succeed");
        assert_eq!(parsed, desc);

        prev_root = desc.latched_post_spectroscopy_state_root;
    }
}

#[test]
fn integration_stage156_cpw_tls_spectroscopy_16_point_tamper_matrix() {
    let resonator_node = make_test_cpw_node(0x32);
    let target_node = make_test_cpw_node(0x42);

    let seed_key = [0x7Du8; 32];
    let engine = CpwTlsSpectroscopyEngine::new(&seed_key);

    let cals = sample_calibration_entries(28);
    let readings = sample_telemetry_readings(28);
    let prev_root = [0x66u8; 32];

    let desc = engine
        .execute_full_cpw_spectroscopy_lifecycle(
            15,
            16,
            PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
            &cals,
            &readings,
            &resonator_node,
            &target_node,
            &prev_root,
        )
        .expect("Lifecycle should succeed");

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), 240);

    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 48, 112, 210];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x3C;
        let res = CpwTlsSpectroscopyDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Tamper at byte offset {} must be detected and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage156_cpw_tls_spectroscopy_performance_and_edge_cases() {
    let node_a = make_test_cpw_node(0xCC);
    let node_b = make_test_cpw_node(0xDD);

    let seed_key = [0x8Eu8; 32];
    let engine = CpwTlsSpectroscopyEngine::new(&seed_key);

    let cals = sample_calibration_entries(22);
    let readings = sample_telemetry_readings(22);
    let prev_root = [0x22u8; 32];

    // 1. Endpoint collision rejection
    let collision_err = engine.execute_full_cpw_spectroscopy_lifecycle(
        1,
        2,
        PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
        &cals,
        &readings,
        &node_a,
        &node_a,
        &prev_root,
    );
    assert_eq!(
        collision_err,
        Err(CpwTlsSpectroscopyError::EndpointCollision(node_a.0))
    );

    // 2. Non-monotonic epoch rejection
    let epoch_err = engine.execute_full_cpw_spectroscopy_lifecycle(
        7,
        7,
        PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
        &cals,
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        epoch_err,
        Err(CpwTlsSpectroscopyError::NonMonotonicEpoch {
            previous: 7,
            offered: 7
        })
    );

    // 3. Unknown profile rejection
    let profile_err = engine.execute_full_cpw_spectroscopy_lifecycle(
        1, 2, 88, &cals, &readings, &node_a, &node_b, &prev_root,
    );
    assert_eq!(
        profile_err,
        Err(CpwTlsSpectroscopyError::UnknownProfile(88))
    );

    // 4. Empty calibration entries
    let empty_cals_err = engine.execute_full_cpw_spectroscopy_lifecycle(
        1,
        2,
        PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
        &[],
        &readings,
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_cals_err,
        Err(CpwTlsSpectroscopyError::EmptyCalibrationEntries)
    );

    // 5. Empty telemetry readings
    let empty_readings_err = engine.execute_full_cpw_spectroscopy_lifecycle(
        1,
        2,
        PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
        &cals,
        &[],
        &node_a,
        &node_b,
        &prev_root,
    );
    assert_eq!(
        empty_readings_err,
        Err(CpwTlsSpectroscopyError::EmptyTelemetryEntries)
    );

    // 6. Direct step 3 latency budget exceeded verification
    let (merkle_root, freq, q) = engine
        .execute_step1_calibrate_cpw_geometry_and_resonator(
            PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
            &cals,
        )
        .expect("step 1 ok");
    let (telemetry_digest, loss, photons, temp, field) = engine
        .execute_step2_measure_tls_spectroscopy_and_loss_tangent(&readings)
        .expect("step 2 ok");

    let simulated_past = Instant::now() - std::time::Duration::from_millis(15);
    let latency_err = engine.execute_step3_verify_cpw_mesh_state_and_latch(
        1,
        2,
        PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
        freq,
        q,
        loss,
        photons,
        temp,
        field,
        cals.len() as u32,
        &node_a,
        &node_b,
        &merkle_root,
        &telemetry_digest,
        &prev_root,
        simulated_past,
    );
    assert!(matches!(
        latency_err,
        Err(CpwTlsSpectroscopyError::LatencyBudgetExceeded { .. })
    ));

    // 7. Merkle tree determinism with empty list
    let empty_root = CpwTlsSpectroscopyEngine::compute_cpw_segments_merkle_root(&[]);
    assert_eq!(empty_root, [0u8; 32]);

    // 8. Single leaf Merkle tree
    let single_cal = sample_calibration_entries(1);
    let single_root = CpwTlsSpectroscopyEngine::compute_cpw_segments_merkle_root(&single_cal);
    let mut expected_leaf = [0u8; 48];
    expected_leaf[0..4].copy_from_slice(&single_cal[0].segment_index.to_le_bytes());
    expected_leaf[4..6].copy_from_slice(&single_cal[0].characteristic_impedance_ohms.to_le_bytes());
    expected_leaf[6..8].copy_from_slice(&single_cal[0].center_trace_width_um.to_le_bytes());
    expected_leaf[8..10].copy_from_slice(&single_cal[0].gap_width_um.to_le_bytes());
    expected_leaf[10..12].copy_from_slice(
        &single_cal[0]
            .kinetic_inductance_fraction_permille
            .to_le_bytes(),
    );
    expected_leaf[12..16].copy_from_slice(&single_cal[0].resonance_freq_mhz.to_le_bytes());
    expected_leaf[16..48].copy_from_slice(&single_cal[0].calibration_digest);
    assert_eq!(single_root, blake3_hash(&expected_leaf));
}
