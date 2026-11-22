#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_anyonic_logical_readout_quorum::{
    make_test_snaq_node, SnaqDescriptor, SnaqLogicalReadoutError, SnaqLogicalReadoutQuorumEngine,
    SnaqReadoutCalibrationEntry, SnaqReadoutTelemetryEntry, MAX_SNAQ_LATENCY_NS,
    PROFILE_FAULT_TOLERANT_MAJORANA_PARITY_VERIFICATION,
    PROFILE_MULTI_FRIDGE_DISTRIBUTED_LOGICAL_MEASUREMENT,
    PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT, PROFILE_ZK_CLASSICAL_RESULT_COMMITMENT_READOUT,
    SNAQ_LOGICAL_READOUT_QUORUM_MAGIC, SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN,
};

#[test]
fn integration_stage267_snaq_logical_readout_quorum_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT,
        PROFILE_MULTI_FRIDGE_DISTRIBUTED_LOGICAL_MEASUREMENT,
        PROFILE_ZK_CLASSICAL_RESULT_COMMITMENT_READOUT,
        PROFILE_FAULT_TOLERANT_MAJORANA_PARITY_VERIFICATION,
    ];

    let calibration: Vec<SnaqReadoutCalibrationEntry> = (1..=16).map(make_test_snaq_node).collect();
    let telemetry: Vec<SnaqReadoutTelemetryEntry> = (1..=16)
        .map(|i| SnaqReadoutTelemetryEntry {
            node_id: i,
            logical_readout_fidelity_permille: 994 + (i % 6),
            quorum_consensus_agreement_permille: 960 + (i % 8) * 5,
            readout_assignment_error_ppm: 25 + (i % 10) * 5,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnaqLogicalReadoutQuorumEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snaq_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 267 lifecycle execution failed");

        assert_eq!(wire.len(), SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAQ_LOGICAL_READOUT_QUORUM_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_readout_nodes_count, 16);
        assert!(desc.mean_logical_readout_fidelity_permille >= 990);
        assert!(desc.mean_quorum_consensus_agreement_permille >= 950);
        assert!(desc.mean_quorum_threshold_permille >= 667);
        assert!(desc.execution_latency_ns <= MAX_SNAQ_LATENCY_NS);

        let decoded =
            SnaqDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage267_snaq_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = SnaqLogicalReadoutQuorumEngine::new(0).with_auth_key(auth_key);

    let calibration: Vec<SnaqReadoutCalibrationEntry> = (1..=12).map(make_test_snaq_node).collect();
    let telemetry: Vec<SnaqReadoutTelemetryEntry> = (1..=12)
        .map(|i| SnaqReadoutTelemetryEntry {
            node_id: i,
            logical_readout_fidelity_permille: 995,
            quorum_consensus_agreement_permille: 980,
            readout_assignment_error_ppm: 30,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_snaq_lifecycle(
            PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT,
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
            SnaqDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }

    let wrong_key = [0x99u8; 32];
    assert!(matches!(
        SnaqDescriptor::from_wire_bytes(&wire, &wrong_key),
        Err(SnaqLogicalReadoutError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage267_snaq_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x77u8; 32];
    let rx_target = [0x88u8; 32];
    let mut engine = SnaqLogicalReadoutQuorumEngine::new(10).with_auth_key(auth_key);

    // Sub-BFT quorum threshold (< 667 permille) rejected
    let bad_quorum = vec![SnaqReadoutCalibrationEntry {
        node_id: 1,
        quorum_threshold_permille: 500,
        readout_integration_window_ns: 300,
        logical_parity_code_distance: 9,
    }];
    assert!(matches!(
        engine.initialize_readout_quorum_and_calibration(
            PROFILE_ZK_CLASSICAL_RESULT_COMMITMENT_READOUT,
            &bad_quorum,
            &tx_master,
            &rx_target,
        ),
        Err(SnaqLogicalReadoutError::QuorumThresholdOutOfBounds { .. })
    ));

    let good_cal = vec![make_test_snaq_node(1), make_test_snaq_node(2)];
    let bad_tel = vec![
        SnaqReadoutTelemetryEntry {
            node_id: 1,
            logical_readout_fidelity_permille: 995,
            quorum_consensus_agreement_permille: 980,
            readout_assignment_error_ppm: 9999,
        },
        SnaqReadoutTelemetryEntry {
            node_id: 2,
            logical_readout_fidelity_permille: 996,
            quorum_consensus_agreement_permille: 985,
            readout_assignment_error_ppm: 25,
        },
    ];
    let good_tel = vec![
        SnaqReadoutTelemetryEntry {
            node_id: 1,
            logical_readout_fidelity_permille: 995,
            quorum_consensus_agreement_permille: 980,
            readout_assignment_error_ppm: 28,
        },
        SnaqReadoutTelemetryEntry {
            node_id: 2,
            logical_readout_fidelity_permille: 996,
            quorum_consensus_agreement_permille: 985,
            readout_assignment_error_ppm: 24,
        },
    ];

    engine
        .initialize_readout_quorum_and_calibration(
            PROFILE_ZK_CLASSICAL_RESULT_COMMITMENT_READOUT,
            &good_cal,
            &tx_master,
            &rx_target,
        )
        .expect("Valid init failed");

    assert!(matches!(
        engine.resolve_readout_telemetry(&bad_tel),
        Err(SnaqLogicalReadoutError::AssignmentErrorOutOfBounds { .. })
    ));

    engine
        .resolve_readout_telemetry(&good_tel)
        .expect("Valid telemetry failed");

    assert!(matches!(
        engine.latch_state(9, 100_000),
        Err(SnaqLogicalReadoutError::NonMonotonicEpoch {
            current: 10,
            attempted: 9
        })
    ));

    let (desc, _) = engine.latch_state(11, 100_000).expect("Valid latch failed");
    assert_eq!(desc.epoch, 11);
}
