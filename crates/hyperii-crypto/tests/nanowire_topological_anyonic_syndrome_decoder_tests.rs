#![forbid(unsafe_code)]
//! Integration tests for Stage 259: Cryogenic Superconducting Nanowire Topological Anyonic Fast Syndrome Decoding & Real-Time Minimum-Weight Matching Engine (`SNAM`, ADR-490, `CONF-241`)

use hyperii_crypto::nanowire_topological_anyonic_syndrome_decoder::{
    make_test_snam_node, SnamDescriptor, SnamSyndromeCalibrationEntry, SnamSyndromeDecoderEngine,
    SnamSyndromeTelemetryEntry, MAX_SNAM_LATENCY_NS, PROFILE_FAST_MWPM_SYNDROME_DECODING,
    PROFILE_NEURAL_CORRELATION_WEIGHTED_MATCHING, PROFILE_REALTIME_FPGA_PIPELINED_ERROR_CORRECTION,
    PROFILE_UNION_FIND_CLUSTERING_DECODER, SNAM_SYNDROME_DECODER_MAGIC,
    SNAM_SYNDROME_DECODER_WIRE_LEN,
};

#[test]
fn test_integration_stage259_snam_full_lifecycle_across_all_profiles() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let profiles = [
        (
            PROFILE_FAST_MWPM_SYNDROME_DECODING,
            "Fast MWPM Syndrome Decoding",
        ),
        (
            PROFILE_UNION_FIND_CLUSTERING_DECODER,
            "Union-Find Clustering Decoder",
        ),
        (
            PROFILE_NEURAL_CORRELATION_WEIGHTED_MATCHING,
            "Neural Correlation Weighted Matching",
        ),
        (
            PROFILE_REALTIME_FPGA_PIPELINED_ERROR_CORRECTION,
            "Real-Time FPGA Pipelined Error Correction",
        ),
    ];

    let entries: Vec<SnamSyndromeCalibrationEntry> = (1..=16).map(make_test_snam_node).collect();

    let telemetry: Vec<SnamSyndromeTelemetryEntry> = (1..=16)
        .map(|i| SnamSyndromeTelemetryEntry {
            node_id: i,
            decoding_fidelity_permille: 992 + (i % 8),
            matching_accuracy_permille: 990 + (i % 9),
            correction_success_margin_permille: 100 + (i % 50),
        })
        .collect();

    for (epoch_idx, &(profile_id, label)) in profiles.iter().enumerate() {
        let mut engine = SnamSyndromeDecoderEngine::new(epoch_idx as u32).with_auth_key(auth_key);

        let (descriptor, wire_bytes) = engine
            .execute_full_snam_lifecycle(
                profile_id,
                &entries,
                &telemetry,
                &tx_master,
                &rx_target,
                (epoch_idx as u32) + 1,
            )
            .unwrap_or_else(|_| panic!("Failed to execute SNAM lifecycle for {label}"));

        assert_eq!(wire_bytes.len(), SNAM_SYNDROME_DECODER_WIRE_LEN);
        assert_eq!(descriptor.magic, SNAM_SYNDROME_DECODER_MAGIC);
        assert_eq!(descriptor.profile_id, profile_id);
        assert_eq!(descriptor.epoch, (epoch_idx as u32) + 1);
        assert_eq!(descriptor.evaluated_syndrome_nodes_count, 16);
        assert!(descriptor.mean_decoding_fidelity_permille >= 950);
        assert!(descriptor.mean_matching_accuracy_permille >= 950);
        assert!(descriptor.mean_correction_cycle_time_ns >= 250);
        assert!(descriptor.mean_correction_success_margin_permille >= 100);
        assert!(descriptor.execution_latency_ns <= MAX_SNAM_LATENCY_NS);

        let parsed = SnamDescriptor::from_wire_bytes(&wire_bytes, &auth_key)
            .unwrap_or_else(|_| panic!("Failed to parse wire bytes for {label}"));
        assert_eq!(parsed, descriptor);
    }
}

#[test]
fn test_integration_stage259_snam_16_point_tamper_matrix() {
    let auth_key = [0x3Cu8; 32];
    let tx_master = [0x01u8; 32];
    let rx_target = [0x02u8; 32];

    let mut engine = SnamSyndromeDecoderEngine::new(0).with_auth_key(auth_key);
    let entries = vec![
        make_test_snam_node(101),
        make_test_snam_node(102),
        make_test_snam_node(103),
    ];
    let telemetry = vec![
        SnamSyndromeTelemetryEntry {
            node_id: 101,
            decoding_fidelity_permille: 994,
            matching_accuracy_permille: 991,
            correction_success_margin_permille: 140,
        },
        SnamSyndromeTelemetryEntry {
            node_id: 102,
            decoding_fidelity_permille: 995,
            matching_accuracy_permille: 992,
            correction_success_margin_permille: 150,
        },
        SnamSyndromeTelemetryEntry {
            node_id: 103,
            decoding_fidelity_permille: 996,
            matching_accuracy_permille: 993,
            correction_success_margin_permille: 160,
        },
    ];

    let (_desc, wire_bytes) = engine
        .execute_full_snam_lifecycle(
            PROFILE_FAST_MWPM_SYNDROME_DECODING,
            &entries,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Execution failed");

    // 16 critical tamper points
    let tamper_offsets = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        2,   // Magic byte 2
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile low byte
        8,   // Epoch low byte
        12,  // Evaluated syndrome nodes count
        16,  // Mean decoding fidelity
        20,  // Mean matching accuracy
        40,  // Latency
        48,  // Master HGEI start
        80,  // Target HGEI start
        112, // Merkle root start
        208, // Keyed BLAKE3 MAC start
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire_bytes;
        tampered[offset] ^= 0xAA;
        assert!(
            SnamDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "Tampered byte at offset {offset} must fail verification"
        );
    }
}

#[test]
fn test_integration_stage259_snam_edge_cases_and_monotonicity() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnamSyndromeDecoderEngine::new(10).with_auth_key(auth_key);

    let entries = vec![make_test_snam_node(1)];
    let telemetry = vec![SnamSyndromeTelemetryEntry {
        node_id: 1,
        decoding_fidelity_permille: 995,
        matching_accuracy_permille: 991,
        correction_success_margin_permille: 130,
    }];

    // Epoch regression check (requested 10 <= current 10)
    let res = engine.execute_full_snam_lifecycle(
        PROFILE_FAST_MWPM_SYNDROME_DECODING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        10,
    );
    assert!(res.is_err());

    // Valid forward epoch transition
    let res = engine.execute_full_snam_lifecycle(
        PROFILE_FAST_MWPM_SYNDROME_DECODING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res.is_ok());

    // Second regression check (requested 11 <= current 11)
    let res2 = engine.execute_full_snam_lifecycle(
        PROFILE_FAST_MWPM_SYNDROME_DECODING,
        &entries,
        &telemetry,
        &tx_master,
        &rx_target,
        11,
    );
    assert!(res2.is_err());
}
