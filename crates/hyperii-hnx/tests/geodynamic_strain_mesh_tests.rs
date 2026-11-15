#![forbid(unsafe_code)]
//! # Stage 200 Integration Tests: Planetary Terrestrial/Subsea Hybrid Fiber-Wireless Coherent Interferometric Geodynamic Strain Sensing Mesh Engine

use hyperii_hnx::geodynamic_strain_mesh::{
    make_test_hgeo_node, HgeoGeodynamicDescriptor, HgeoGeodynamicEngine, HgeoGeodynamicError,
    HgeoGeodynamicTelemetryEntry, HgeoSectorCalibrationEntry, FLAG_ALL_HGEO_STAGES,
    HGEO_GEODYNAMIC_MAGIC, HGEO_GEODYNAMIC_VERSION, HGEO_GEODYNAMIC_WIRE_LEN, MAX_HGEO_LATENCY_NS,
    PROFILE_CONTINENTAL_FAULT_ZONE_COHERENT_INTERFEROMETER,
    PROFILE_HYBRID_OPTICAL_WIRELESS_VOLCANIC_EARTHQUAKE_MESH,
    PROFILE_PLANETARY_TSUNAMI_EARLY_WARNING_OCEAN_BOTTOM_CABLE,
    PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
};

fn generate_test_calibrations(count: usize) -> Vec<HgeoSectorCalibrationEntry> {
    (0..count)
        .map(|i| HgeoSectorCalibrationEntry {
            sector_index: i as u32,
            cable_length_km: 150 + ((i % 50) as u32) * 20,
            interferometric_snr_cb: 3_500 + ((i % 25) as u32) * 80,
            optical_phase_drift_urad_s: 400 + ((i % 30) as u32) * 50,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<HgeoGeodynamicTelemetryEntry> {
    (0..count)
        .map(|i| HgeoGeodynamicTelemetryEntry {
            sector_index: i as u32,
            seismic_strain_picostrain: 2_400 + ((i % 40) as u32) * 250,
            geo_acoustic_velocity_m_s: 4_500 + ((i % 30) as u32) * 100,
            common_mode_rejection_cb: 5_200 + ((i % 20) as u32) * 90,
        })
        .collect()
}

#[test]
fn integration_stage200_hgeo_geodynamic_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
        PROFILE_CONTINENTAL_FAULT_ZONE_COHERENT_INTERFEROMETER,
        PROFILE_HYBRID_OPTICAL_WIRELESS_VOLCANIC_EARTHQUAKE_MESH,
        PROFILE_PLANETARY_TSUNAMI_EARLY_WARNING_OCEAN_BOTTOM_CABLE,
    ];

    let mut current_epoch = 200;
    let mut engine = HgeoGeodynamicEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_hgeo_node((0x20 + step_idx) as u8);
        let node_b = make_test_hgeo_node((0xA0 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(24);
        let telemetry = generate_test_telemetry(24);

        let (desc, wire) = engine
            .execute_full_hgeo_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("HGEO full lifecycle execution must succeed");

        assert_eq!(wire.len(), HGEO_GEODYNAMIC_WIRE_LEN);
        assert_eq!(&wire[0..4], &HGEO_GEODYNAMIC_MAGIC);
        assert_eq!(wire[4], HGEO_GEODYNAMIC_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HGEO_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_sector_count, 24);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_HGEO_LATENCY_NS);

        let decoded = HgeoGeodynamicDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage200_hgeo_geodynamic_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HgeoGeodynamicEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_hgeo_node(0x51);
    let node_b = make_test_hgeo_node(0x52);

    let (_desc, wire) = engine
        .execute_full_hgeo_lifecycle(
            PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = HgeoGeodynamicDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let key_tamper_res = HgeoGeodynamicDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(matches!(
        key_tamper_res,
        Err(HgeoGeodynamicError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage200_hgeo_geodynamic_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = HgeoGeodynamicEngine::new(50).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(12);
    let telemetry = generate_test_telemetry(12);
    let node_a = make_test_hgeo_node(0x61);
    let node_b = make_test_hgeo_node(0x62);

    // Non-monotonic epoch rejection
    assert!(matches!(
        engine.execute_full_hgeo_lifecycle(
            PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
            &calibrations,
            &telemetry,
            50,
            &node_a,
            &node_b,
        ),
        Err(HgeoGeodynamicError::NonMonotonicEpoch { .. })
    ));

    // Endpoint identity collision
    assert!(matches!(
        engine.execute_full_hgeo_lifecycle(
            PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        ),
        Err(HgeoGeodynamicError::EndpointIdentityCollision)
    ));

    // Invalid profile ID
    assert!(matches!(
        engine.execute_full_hgeo_lifecycle(0, &calibrations, &telemetry, 52, &node_a, &node_b,),
        Err(HgeoGeodynamicError::InvalidProfileId { .. })
    ));

    // Empty calibrations
    assert!(matches!(
        engine.execute_full_hgeo_lifecycle(
            PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
            &[],
            &telemetry,
            53,
            &node_a,
            &node_b,
        ),
        Err(HgeoGeodynamicError::EmptyCalibrationEntries)
    ));

    // Empty telemetry
    assert!(matches!(
        engine.execute_full_hgeo_lifecycle(
            PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
            &calibrations,
            &[],
            54,
            &node_a,
            &node_b,
        ),
        Err(HgeoGeodynamicError::EmptyTelemetryEntries)
    ));
}
