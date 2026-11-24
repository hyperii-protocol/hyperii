#![forbid(unsafe_code)]

use hyperii_hnx::space_ground_cv_anyonic_multibeam_optical_crosslink_fabric::{
    make_test_hamb_node, HambBeamCalibrationEntry, HambBeamTelemetryEntry, HambDescriptor,
    HambMultiBeamCrosslinkEngine, HambMultiBeamCrosslinkError, HAMB_CROSSLINK_MAGIC,
    HAMB_CROSSLINK_WIRE_LEN, MAX_HAMB_LATENCY_NS, PROFILE_DEEP_SPACE_INTERPLANETARY_OPTICAL_MESH,
    PROFILE_HIGH_CAPACITY_COHERENT_BEAM_DIRECTOR, PROFILE_PLANETARY_RELAY_ROUTING_FABRIC,
    PROFILE_SPACE_GROUND_CV_ANYONIC_MULTIBEAM_CROSSLINK,
};

#[test]
fn integration_stage276_hamb_multibeam_optical_crosslink_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_SPACE_GROUND_CV_ANYONIC_MULTIBEAM_CROSSLINK,
        PROFILE_PLANETARY_RELAY_ROUTING_FABRIC,
        PROFILE_HIGH_CAPACITY_COHERENT_BEAM_DIRECTOR,
        PROFILE_DEEP_SPACE_INTERPLANETARY_OPTICAL_MESH,
    ];

    let calibration: Vec<HambBeamCalibrationEntry> = (1..=16).map(make_test_hamb_node).collect();
    let telemetry: Vec<HambBeamTelemetryEntry> = (1..=16)
        .map(|i| HambBeamTelemetryEntry {
            node_id: i,
            optical_throughput_gbps: 400 + (i % 8) * 50,
            pointing_accuracy_nrad: 40 + (i % 12) * 3,
            relay_hop_count: 1 + (i % 5),
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HambMultiBeamCrosslinkEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hamb_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 276 lifecycle execution failed");

        assert_eq!(wire.len(), HAMB_CROSSLINK_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMB_CROSSLINK_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_beam_nodes_count, 16);
        assert!(desc.mean_optical_throughput_gbps >= 400);
        assert!(desc.mean_beam_divergence_urad >= 10);
        assert!(desc.execution_latency_ns <= MAX_HAMB_LATENCY_NS);

        let decoded =
            HambDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage276_hamb_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HambMultiBeamCrosslinkEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<HambBeamCalibrationEntry> = (1..=12).map(make_test_hamb_node).collect();
    let telemetry: Vec<HambBeamTelemetryEntry> = (1..=12)
        .map(|i| HambBeamTelemetryEntry {
            node_id: i,
            optical_throughput_gbps: 850,
            pointing_accuracy_nrad: 45,
            relay_hop_count: 2,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hamb_lifecycle(
            PROFILE_SPACE_GROUND_CV_ANYONIC_MULTIBEAM_CROSSLINK,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle failed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 144, 208];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;
        assert!(
            HambDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        HambDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(HambMultiBeamCrosslinkError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage276_hamb_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = HambMultiBeamCrosslinkEngine::new(10).with_auth_key(auth_key);

    // Beam divergence out of bounds rejected (> 100 urad)
    let bad_cal = vec![HambBeamCalibrationEntry {
        node_id: 1,
        beam_divergence_urad: 150, // > 100 urad
        relay_switching_latency_us: 20,
        intersatellite_link_margin_db: 15,
    }];
    assert!(matches!(
        engine.initialize_multibeam_mesh_and_calibration(
            PROFILE_HIGH_CAPACITY_COHERENT_BEAM_DIRECTOR,
            &bad_cal,
            &tx_master,
            &rx_target,
        ),
        Err(HambMultiBeamCrosslinkError::BeamDivergenceOutOfBounds { .. })
    ));

    // Valid calibration
    let good_cal = vec![make_test_hamb_node(1)];
    engine
        .initialize_multibeam_mesh_and_calibration(
            PROFILE_HIGH_CAPACITY_COHERENT_BEAM_DIRECTOR,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .unwrap();

    // Telemetry throughput out of bounds (< 10 Gbps)
    let bad_tel = vec![HambBeamTelemetryEntry {
        node_id: 1,
        optical_throughput_gbps: 2, // < 10 Gbps
        pointing_accuracy_nrad: 25,
        relay_hop_count: 1,
    }];
    assert!(matches!(
        engine.resolve_beam_telemetry(&bad_tel),
        Err(HambMultiBeamCrosslinkError::OpticalThroughputOutOfBounds { .. })
    ));

    // Valid telemetry
    let good_tel = vec![HambBeamTelemetryEntry {
        node_id: 1,
        optical_throughput_gbps: 100,
        pointing_accuracy_nrad: 25,
        relay_hop_count: 1,
    }];
    engine.resolve_beam_telemetry(&good_tel).unwrap();

    // Epoch regression rejected (10 <= 10)
    assert!(matches!(
        engine.latch_state(10, 500),
        Err(HambMultiBeamCrosslinkError::NonMonotonicEpoch {
            current: 10,
            attempted: 10
        })
    ));

    // Valid progression
    let (desc, wire) = engine.latch_state(11, 200).unwrap();
    assert_eq!(desc.epoch, 11);
    assert_eq!(wire.len(), HAMB_CROSSLINK_WIRE_LEN);
}
