#![forbid(unsafe_code)]

//! Stage 295: SNMF Integration & Conformance Tests (CONF-277)

use hyperii_crypto::nanowire_topological_braiding_charge_fusion_interferometry::*;

#[test]
fn integration_stage295_snmf_fusion_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmfFusionEngine::new(0).with_auth_key(auth_key);

    let mut calibration = Vec::with_capacity(16);
    let mut telemetry = Vec::with_capacity(16);

    for i in 1..=16 {
        calibration.push(SnmfFusionCalibrationEntry {
            node_id: i,
            interferometer_loops: 2 + (i % 6),
            cryogenic_temp_uk: 10_000 + i * 500,
            tunneling_coupling_khz: 1_000 + i * 100,
        });
        telemetry.push(SnmfInterferometryTelemetryEntry {
            node_id: i,
            fusion_fidelity_permille: 980 + (i % 20),
            charge_contrast_ratio_db: 30 + (i % 40),
            coherence_margin_ppm: 50 + (i % 20) * 5,
        });
    }

    let (desc, wire) = engine
        .execute_full_snmf_lifecycle(
            PROFILE_TOPOLOGICAL_CHARGE_FUSION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Stage 295 SNMF full lifecycle execution must succeed");

    assert_eq!(wire.len(), SNMF_BRAID_FUSION_WIRE_LEN);
    assert_eq!(desc.magic, SNMF_BRAID_FUSION_MAGIC);
    assert_eq!(desc.version, SNMF_WIRE_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_SNMF_STAGES);
    assert_eq!(desc.profile_id, PROFILE_TOPOLOGICAL_CHARGE_FUSION);
    assert_eq!(desc.epoch, 1);
    assert_eq!(desc.evaluated_nodes_count, 16);
    assert!(desc.mean_fusion_fidelity_permille >= 950);
    assert!(desc.mean_charge_contrast_ratio_db >= 20);
    assert!(desc.execution_latency_ns <= MAX_SNMF_LATENCY_NS);

    let decoded = SnmfDescriptor::from_wire_bytes(&wire, &auth_key)
        .expect("Decoded descriptor must match wire bytes");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage295_snmf_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = SnmfFusionEngine::new(10).with_auth_key(auth_key);

    let calibration = vec![make_test_snmf_node(1)];
    let telemetry = vec![SnmfInterferometryTelemetryEntry {
        node_id: 1,
        fusion_fidelity_permille: 990,
        charge_contrast_ratio_db: 50,
        coherence_margin_ppm: 60,
    }];

    // Attempt epoch regression to 9
    let res = engine.execute_full_snmf_lifecycle(
        PROFILE_TOPOLOGICAL_CHARGE_FUSION,
        &calibration,
        &telemetry,
        &tx_master,
        &rx_target,
        9,
    );
    assert!(matches!(
        res,
        Err(SnmfFusionError::NonMonotonicEpoch {
            current: 10,
            attempted: 9
        })
    ));
}

#[test]
fn integration_stage295_snmf_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0xAAu8; 32];
    let rx_target = [0xBBu8; 32];

    let mut engine = SnmfFusionEngine::new(0).with_auth_key(auth_key);

    let calibration = vec![make_test_snmf_node(1), make_test_snmf_node(2)];
    let telemetry = vec![
        SnmfInterferometryTelemetryEntry {
            node_id: 1,
            fusion_fidelity_permille: 985,
            charge_contrast_ratio_db: 40,
            coherence_margin_ppm: 50,
        },
        SnmfInterferometryTelemetryEntry {
            node_id: 2,
            fusion_fidelity_permille: 995,
            charge_contrast_ratio_db: 60,
            coherence_margin_ppm: 70,
        },
    ];

    let (_desc, wire) = engine
        .execute_full_snmf_lifecycle(
            PROFILE_TOPOLOGICAL_CHARGE_FUSION,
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
        let res = SnmfDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}
