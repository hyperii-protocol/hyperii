#![forbid(unsafe_code)]

//! Stage 300: HAMU Integration & Conformance Tests (CONF-282)

use hyperii_hnx::space_ground_cv_anyonic_interplanetary_frequency_comb_channelization_fabric::*;

fn make_test_hamu_node_local(id: u32) -> HamuCombCalibrationEntry {
    HamuCombCalibrationEntry {
        node_id: id,
        subcarrier_count: 64,
        channel_spacing_ghz: 50,
        optical_bandwidth_nm: 40,
    }
}

#[test]
fn integration_stage300_hamu_frequency_comb_lifecycle_success() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamuCombChannelizationEngine::new(0).with_auth_key(auth_key);

    let mut calibration = Vec::with_capacity(16);
    let mut telemetry = Vec::with_capacity(16);

    for i in 1..=16 {
        calibration.push(HamuCombCalibrationEntry {
            node_id: i,
            subcarrier_count: 32 + (i % 32) * 8,
            channel_spacing_ghz: 20 + (i % 10) * 5,
            optical_bandwidth_nm: 20 + (i % 10) * 10,
        });
        telemetry.push(HamuCombTelemetryEntry {
            node_id: i,
            comb_fidelity_permille: 950 + (i % 25),
            crosstalk_suppression_db: 40 + (i % 20),
            carrier_offset_hz: 100 + i * 50,
        });
    }

    let (desc, wire) = engine
        .execute_full_hamu_lifecycle(
            PROFILE_KERR_SOLITON_MICROCOMB_CHANNELIZATION,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Stage 300 HAMU full lifecycle execution must succeed");

    assert_eq!(wire.len(), HAMU_COMB_WIRE_LEN);
    assert_eq!(desc.magic, HAMU_COMB_MAGIC);
    assert_eq!(desc.version, HAMU_WIRE_VERSION);
    assert_eq!(desc.flags, FLAG_ALL_HAMU_STAGES);
    assert_eq!(
        desc.profile_id,
        PROFILE_KERR_SOLITON_MICROCOMB_CHANNELIZATION
    );
    assert_eq!(desc.epoch, 1);
    assert_eq!(desc.evaluated_nodes_count, 16);
    assert!(desc.mean_comb_fidelity_permille >= 900);
    assert!(desc.mean_crosstalk_suppression_db >= 25);
    assert!(desc.execution_latency_ns <= MAX_HAMU_LATENCY_NS);

    let decoded = HamuDescriptor::from_wire_bytes(&wire, &auth_key)
        .expect("Decoded descriptor must match wire bytes");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage300_hamu_non_monotonic_epoch_rejection() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamuCombChannelizationEngine::new(10).with_auth_key(auth_key);

    let calibration = vec![make_test_hamu_node_local(1)];
    let telemetry = vec![HamuCombTelemetryEntry {
        node_id: 1,
        comb_fidelity_permille: 980,
        crosstalk_suppression_db: 50,
        carrier_offset_hz: 500,
    }];

    // Attempt epoch regression: epoch 5 <= 10
    let err = engine
        .execute_full_hamu_lifecycle(
            PROFILE_ELECTRO_OPTIC_FREQUENCY_COMB_SLICING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            5,
        )
        .expect_err("Epoch regression must be rejected");

    assert!(matches!(
        err,
        HamuCombError::NonMonotonicEpoch {
            current: 10,
            next: 5
        }
    ));
}

#[test]
fn integration_stage300_hamu_adversarial_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    let mut engine = HamuCombChannelizationEngine::new(0).with_auth_key(auth_key);

    let calibration = vec![make_test_hamu_node_local(1), make_test_hamu_node_local(2)];
    let telemetry = vec![
        HamuCombTelemetryEntry {
            node_id: 1,
            comb_fidelity_permille: 985,
            crosstalk_suppression_db: 52,
            carrier_offset_hz: 300,
        },
        HamuCombTelemetryEntry {
            node_id: 2,
            comb_fidelity_permille: 992,
            crosstalk_suppression_db: 60,
            carrier_offset_hz: 150,
        },
    ];

    let (_desc, wire) = engine
        .execute_full_hamu_lifecycle(
            PROFILE_ANYONIC_CV_SUBCARRIER_DEMULTIPLEXING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle ok");

    // 16-point adversarial bit-tamper matrix across distinct byte offsets
    let tamper_offsets = [
        0, 3, 4, 5, 6, 8, 12, 40, 48, 80, 112, 144, 176, 196, 207, 239,
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x80;
        let res = HamuDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Adversarial bit inversion at offset {offset} must fail MAC verification"
        );
    }
}
