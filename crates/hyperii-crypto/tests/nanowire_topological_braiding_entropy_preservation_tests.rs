#![forbid(unsafe_code)]

//! Stage 297: SNMQ Integration & Conformance Tests (CONF-279)

use hyperii_crypto::nanowire_topological_braiding_entropy_preservation::*;

fn make_test_snmq_node(id: u32) -> SnmqEntropyCalibrationEntry {
    SnmqEntropyCalibrationEntry {
        node_id: id,
        topological_braid_loops: 8,
        cryogenic_temp_uk: 15_000,
        quantum_coherence_time_us: 1_000,
    }
}

#[test]
fn integration_stage297_snmq_entropy_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmqEntropyPreservationEngine::new(0).with_auth_key(auth_key);

    let mut calibration = Vec::with_capacity(16);
    let mut telemetry = Vec::with_capacity(16);

    for i in 1..=16 {
        calibration.push(SnmqEntropyCalibrationEntry {
            node_id: i,
            topological_braid_loops: 2 + (i % 6),
            cryogenic_temp_uk: 10_000 + i * 500,
            quantum_coherence_time_us: 1_000 + i * 100,
        });
        telemetry.push(SnmqPreservationTelemetryEntry {
            node_id: i,
            entropy_fidelity_permille: 980 + (i % 20),
            entanglement_entropy_millinats: 1_200 + (i % 40) * 10,
            coherence_margin_ppm: 50 + (i % 20) * 5,
        });
    }

    let (desc, wire) = engine
        .execute_full_snmq_lifecycle(
            PROFILE_ENTROPY_QUANTIFICATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Stage 297 SNMQ full lifecycle execution must succeed");

    assert_eq!(wire.len(), SNMQ_ENTROPY_PRESERVATION_WIRE_LEN);
    assert_eq!(desc.magic, SNMQ_ENTROPY_PRESERVATION_MAGIC);
    assert_eq!(desc.version, SNMQ_WIRE_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_SNMQ_STAGES);
    assert_eq!(desc.profile_id, PROFILE_ENTROPY_QUANTIFICATION);
    assert_eq!(desc.epoch, 1);
    assert_eq!(desc.evaluated_nodes_count, 16);
    assert!(desc.mean_entropy_fidelity_permille >= 950);
    assert!(desc.mean_entanglement_entropy_millinats >= 100);
    assert!(desc.execution_latency_ns <= MAX_SNMQ_LATENCY_NS);

    let decoded = SnmqDescriptor::from_wire_bytes(&wire, &auth_key)
        .expect("Decoded descriptor must match wire bytes");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage297_snmq_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmqEntropyPreservationEngine::new(10).with_auth_key(auth_key);

    let calibration = vec![make_test_snmq_node(1)];
    let telemetry = vec![SnmqPreservationTelemetryEntry {
        node_id: 1,
        entropy_fidelity_permille: 990,
        entanglement_entropy_millinats: 1500,
        coherence_margin_ppm: 60,
    }];

    // Attempt epoch regression to 9
    let res = engine.execute_full_snmq_lifecycle(
        PROFILE_ENTROPY_QUANTIFICATION,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        9,
    );
    assert!(matches!(
        res,
        Err(SnmqEntropyPreservationError::NonMonotonicEpoch {
            current: 10,
            next: 9
        })
    ));
}

#[test]
fn integration_stage297_snmq_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let mut engine = SnmqEntropyPreservationEngine::new(0).with_auth_key(auth_key);

    let calibration = vec![make_test_snmq_node(1), make_test_snmq_node(2)];
    let telemetry = vec![
        SnmqPreservationTelemetryEntry {
            node_id: 1,
            entropy_fidelity_permille: 985,
            entanglement_entropy_millinats: 1400,
            coherence_margin_ppm: 50,
        },
        SnmqPreservationTelemetryEntry {
            node_id: 2,
            entropy_fidelity_permille: 995,
            entanglement_entropy_millinats: 1600,
            coherence_margin_ppm: 70,
        },
    ];

    let (_desc, wire) = engine
        .execute_full_snmq_lifecycle(
            PROFILE_ENTROPY_QUANTIFICATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Execution must succeed");

    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;
        let res = SnmqDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}
