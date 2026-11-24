#![forbid(unsafe_code)]

//! Stage 293: SNMR Integration & Conformance Tests (CONF-275)

use hyperii_crypto::nanowire_topological_braiding_resiliency_backpressure::*;

#[test]
fn integration_stage293_snmr_resiliency_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmrResiliencyEngine::new(0).with_auth_key(auth_key);

    let mut calibration = Vec::with_capacity(16);
    let mut telemetry = Vec::with_capacity(16);

    for i in 1..=16 {
        calibration.push(SnmrResiliencyCalibrationEntry {
            node_id: i,
            multipath_redundancy_factor: 2 + (i % 6),
            cryogenic_temp_uk: 10_000 + i * 500,
            failover_latency_ns: 50 + i * 20,
        });
        telemetry.push(SnmrBackpressureTelemetryEntry {
            node_id: i,
            resiliency_fidelity_permille: 980 + (i % 20),
            backpressure_suppression_db: 30 + (i % 40),
            coherence_margin_ppm: 50 + (i % 20) * 5,
        });
    }

    let (desc, wire) = engine
        .execute_full_snmr_lifecycle(
            PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Stage 293 SNMR full lifecycle execution must succeed");

    assert_eq!(wire.len(), SNMR_BRAID_RESILIENCY_WIRE_LEN);
    assert_eq!(desc.magic, SNMR_BRAID_RESILIENCY_MAGIC);
    assert_eq!(desc.version, SNMR_WIRE_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_SNMR_STAGES);
    assert_eq!(desc.profile_id, PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING);
    assert_eq!(desc.epoch, 1);
    assert_eq!(desc.evaluated_nodes_count, 16);
    assert!(desc.mean_resiliency_fidelity_permille >= 950);
    assert!(desc.mean_backpressure_suppression_db >= 20);
    assert!(desc.execution_latency_ns <= MAX_SNMR_LATENCY_NS);

    let decoded = SnmrDescriptor::from_wire_bytes(&wire, &auth_key)
        .expect("Decoded descriptor must match wire bytes");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage293_snmr_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmrResiliencyEngine::new(10).with_auth_key(auth_key);

    let calibration = vec![make_test_snmr_node(1)];
    let telemetry = vec![SnmrBackpressureTelemetryEntry {
        node_id: 1,
        resiliency_fidelity_permille: 990,
        backpressure_suppression_db: 50,
        coherence_margin_ppm: 60,
    }];

    // Attempt epoch regression to 9
    let res = engine.execute_full_snmr_lifecycle(
        PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        9,
    );
    assert!(matches!(
        res,
        Err(SnmrResiliencyError::NonMonotonicEpoch {
            current: 10,
            attempted: 9
        })
    ));
}

#[test]
fn integration_stage293_snmr_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let mut engine = SnmrResiliencyEngine::new(0).with_auth_key(auth_key);

    let calibration = vec![make_test_snmr_node(1), make_test_snmr_node(2)];
    let telemetry = vec![
        SnmrBackpressureTelemetryEntry {
            node_id: 1,
            resiliency_fidelity_permille: 985,
            backpressure_suppression_db: 40,
            coherence_margin_ppm: 50,
        },
        SnmrBackpressureTelemetryEntry {
            node_id: 2,
            resiliency_fidelity_permille: 995,
            backpressure_suppression_db: 60,
            coherence_margin_ppm: 70,
        },
    ];

    let (_desc, wire) = engine
        .execute_full_snmr_lifecycle(
            PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING,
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
        let res = SnmrDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}
