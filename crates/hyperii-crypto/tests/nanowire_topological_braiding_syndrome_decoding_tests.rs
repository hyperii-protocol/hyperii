#![forbid(unsafe_code)]

use hyperii_crypto::nanowire_topological_braiding_syndrome_decoding::{
    make_test_snfd_node, SnfdDecodingEngine, SnfdDecodingError, SnfdDecodingTelemetryEntry,
    SnfdDescriptor, SnfdLatticeCalibrationEntry, MAX_SNFD_LATENCY_NS,
    PROFILE_FAULT_TOLERANT_BRAID_FEEDBACK_LOOP, PROFILE_MINIMUM_WEIGHT_PERFECT_MATCHING_DECODER,
    PROFILE_REALTIME_SYNDROME_EXTRACTION, PROFILE_UNION_FIND_LATTICE_ERROR_CORRECTION,
    SNFD_DECODING_MAGIC, SNFD_DECODING_WIRE_LEN,
};

#[test]
fn integration_stage279_snfd_syndrome_decoding_full_lifecycle_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let profiles = [
        PROFILE_REALTIME_SYNDROME_EXTRACTION,
        PROFILE_MINIMUM_WEIGHT_PERFECT_MATCHING_DECODER,
        PROFILE_UNION_FIND_LATTICE_ERROR_CORRECTION,
        PROFILE_FAULT_TOLERANT_BRAID_FEEDBACK_LOOP,
    ];

    let calibration: Vec<SnfdLatticeCalibrationEntry> = (1..=16).map(make_test_snfd_node).collect();
    let telemetry: Vec<SnfdDecodingTelemetryEntry> = (1..=16)
        .map(|i| SnfdDecodingTelemetryEntry {
            node_id: i,
            syndrome_extraction_fidelity_permille: 950 + (i % 5) * 10,
            decoding_success_rate_permille: 960 + (i % 4) * 10,
            residual_defect_count: i % 2,
        })
        .collect();

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnfdDecodingEngine::new(idx as u32).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snfd_lifecycle(
                profile,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                (idx + 1) as u32,
            )
            .expect("Stage 279 lifecycle execution failed");

        assert_eq!(wire.len(), SNFD_DECODING_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNFD_DECODING_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_lattice_nodes_count, 16);
        assert!(desc.mean_syndrome_extraction_fidelity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_SNFD_LATENCY_NS);

        let decoded =
            SnfdDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage279_snfd_16_point_adversarial_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let calibration: Vec<SnfdLatticeCalibrationEntry> = (1..=16).map(make_test_snfd_node).collect();
    let telemetry: Vec<SnfdDecodingTelemetryEntry> = (1..=16)
        .map(|i| SnfdDecodingTelemetryEntry {
            node_id: i,
            syndrome_extraction_fidelity_permille: 950 + (i % 5) * 10,
            decoding_success_rate_permille: 960 + (i % 4) * 10,
            residual_defect_count: i % 2,
        })
        .collect();

    let mut engine = SnfdDecodingEngine::new(0).with_auth_key(auth_key);
    let (_desc, wire) = engine
        .execute_full_snfd_lifecycle(
            PROFILE_REALTIME_SYNDROME_EXTRACTION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Baseline execution failed");

    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Node count
        16,  // Mean fidelity
        20,  // Mean success rate
        24,  // Mean error weight
        40,  // Latency ns
        48,  // Master HGEI
        80,  // Target HGEI
        112, // Merkle root
        144, // Telemetry digest
        208, // MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        assert!(
            SnfdDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tamper at offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage279_snfd_boundary_validation_and_epoch_regression() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnfdDecodingEngine::new(50).with_auth_key(auth_key);
    let calibration: Vec<SnfdLatticeCalibrationEntry> = (1..=8).map(make_test_snfd_node).collect();
    let telemetry: Vec<SnfdDecodingTelemetryEntry> = (1..=8)
        .map(|i| SnfdDecodingTelemetryEntry {
            node_id: i,
            syndrome_extraction_fidelity_permille: 950,
            decoding_success_rate_permille: 960,
            residual_defect_count: 0,
        })
        .collect();

    let res_reg = engine.execute_full_snfd_lifecycle(
        PROFILE_REALTIME_SYNDROME_EXTRACTION,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        50,
    );
    assert_eq!(
        res_reg.unwrap_err(),
        SnfdDecodingError::NonMonotonicEpoch {
            current: 50,
            attempted: 50
        }
    );

    let res_ok = engine.execute_full_snfd_lifecycle(
        PROFILE_REALTIME_SYNDROME_EXTRACTION,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        51,
    );
    assert!(res_ok.is_ok());
}
