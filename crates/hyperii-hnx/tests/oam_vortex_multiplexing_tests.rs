#![forbid(unsafe_code)]
//! # Stage 218 Integration Tests: Orbital Angular Momentum (OAM) Vortex Beam Trans-Planetary Spatial Multiplexing Mesh Engine

use hyperii_hnx::oam_vortex_multiplexing::{
    make_test_oamx_node, OamxBeamCalibrationEntry, OamxVortexMultiplexingDescriptor,
    OamxVortexMultiplexingEngine, OamxVortexMultiplexingError, OamxVorticityTelemetryEntry,
    FLAG_ALL_OAMX_STAGES, MAX_OAMX_LATENCY_NS, OAMX_VORTEX_MULTIPLEXING_MAGIC,
    OAMX_VORTEX_MULTIPLEXING_VERSION, OAMX_VORTEX_MULTIPLEXING_WIRE_LEN,
    PROFILE_ATMOSPHERIC_TURBULENCE_VORTICITY_EQUALIZATION,
    PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING,
    PROFILE_TOPOLOGICAL_CHARGE_SPATIAL_DIVERSITY,
    PROFILE_TRANS_PLANETARY_HIGH_DIMENSIONAL_ENTANGLED_OAM,
};

fn generate_test_calibrations(count: usize) -> Vec<OamxBeamCalibrationEntry> {
    (0..count)
        .map(|i| OamxBeamCalibrationEntry {
            channel_id: i as u32,
            topological_charge_l: 1 + ((i % 8) as u32),
            wavelength_pm: 1_550_000 + ((i % 10) as u32) * 100,
            beam_waist_radius_um: 40_000 + ((i % 15) as u32) * 1_000,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<OamxVorticityTelemetryEntry> {
    (0..count)
        .map(|i| OamxVorticityTelemetryEntry {
            channel_id: i as u32,
            crosstalk_suppression_mdb: 30_000 + ((i % 20) as u32) * 500,
            wavefront_coherence_permille: 980 + ((i % 10) as u32),
            channel_ber_ppb: 15 + ((i % 10) as u32),
        })
        .collect()
}

#[test]
fn integration_stage218_oamx_vortex_multiplexing_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING,
        PROFILE_TOPOLOGICAL_CHARGE_SPATIAL_DIVERSITY,
        PROFILE_ATMOSPHERIC_TURBULENCE_VORTICITY_EQUALIZATION,
        PROFILE_TRANS_PLANETARY_HIGH_DIMENSIONAL_ENTANGLED_OAM,
    ];

    let mut current_epoch = 100;
    let mut engine = OamxVortexMultiplexingEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_oamx_node((0x10 + step_idx) as u8);
        let node_b = make_test_oamx_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_oamx_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("OAMX full lifecycle execution must succeed");

        assert_eq!(wire.len(), OAMX_VORTEX_MULTIPLEXING_WIRE_LEN);
        assert_eq!(&wire[0..4], &OAMX_VORTEX_MULTIPLEXING_MAGIC);
        assert_eq!(wire[4], OAMX_VORTEX_MULTIPLEXING_VERSION);
        assert_eq!(wire[5], FLAG_ALL_OAMX_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_oam_channel_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_OAMX_LATENCY_NS);

        let decoded = OamxVortexMultiplexingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage218_oamx_vortex_multiplexing_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = OamxVortexMultiplexingEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_oamx_node(0x31);
    let node_b = make_test_oamx_node(0x32);

    let (_desc, wire) = engine
        .execute_full_oamx_lifecycle(
            PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING,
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

        let res = OamxVortexMultiplexingDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = OamxVortexMultiplexingDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage218_oamx_vortex_multiplexing_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = OamxVortexMultiplexingEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_oamx_node(0x44);
    let node_b = make_test_oamx_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_oamx_lifecycle(
            PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        OamxVortexMultiplexingError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = OamxVortexMultiplexingEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_oamx_lifecycle(
            PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        OamxVortexMultiplexingError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
