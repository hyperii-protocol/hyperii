#![forbid(unsafe_code)]
//! Integration tests for Stage 73: End-to-End Industrial IoT Edge Wire Lifecycle (Walkthrough 1).
//!
//! Master Specification §13.4.1 (Appendix D), Table 11.4, Feature F16 (Micro Profile),
//! `ADR-301`, `ADR-302`, `ADR-306`, `ADR-312`, `ADR-315`, `ADR-317`.

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::iot_lifecycle::{
    IndustrialIotLifecycleDescriptor, IotLifecycleEngine, IotLifecycleError,
    FLAG_MAHE_HANDSHAKE_VERIFIED, FLAG_PAWR_DISCOVERED, FLAG_SOA_TELEMETRY_INGESTED,
    FLAG_TREE_KES_OFFLINE_VALID, IOT_BLE_L2CAP_PSM, IOT_LIFECYCLE_MAGIC, MAHE_TOTAL_FLIGHT_BYTES,
    WIRE_LEN,
};

#[test]
fn integration_stage73_complete_walkthrough_execution() {
    let gw = HgeiV3([0x10; 32]);
    let robot = HgeiV3([0x20; 32]);
    let auth_key = [0x55; 32];
    let token = [0xAA; 24];

    let engine = IotLifecycleEngine::new(gw, robot, auth_key);
    let desc = engine
        .run_complete_walkthrough(token, 1000)
        .expect("Walkthrough 1 must execute completely");

    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_PAWR_DISCOVERED
            | FLAG_MAHE_HANDSHAKE_VERIFIED
            | FLAG_TREE_KES_OFFLINE_VALID
            | FLAG_SOA_TELEMETRY_INGESTED
    );
    assert_eq!(desc.subevent_slot_us, 250);
    assert_eq!(desc.telemetry_hz, 1000);
    assert_eq!(desc.soa_columns_count, 3);
    assert_eq!(desc.mahe_total_flight_bytes, MAHE_TOTAL_FLIGHT_BYTES);
    assert_eq!(IOT_BLE_L2CAP_PSM, 0x0085);
    assert_eq!(desc.gateway_hgei, gw);
    assert_eq!(desc.robot_device_hgei, robot);
    assert_ne!(desc.mahe_flight_merkle_root, [0u8; 32]);
    assert_ne!(desc.soa_payload_hash, [0u8; 32]);

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &IOT_LIFECYCLE_MAGIC);

    let decoded = IndustrialIotLifecycleDescriptor::from_bytes(&wire, &auth_key)
        .expect("Wire decoding must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage73_soa_column_alignment_and_collision_checks() {
    let gw = HgeiV3([0x33; 32]);
    let robot = HgeiV3([0x44; 32]);
    let auth_key = [0x77; 32];
    let engine = IotLifecycleEngine::new(gw, robot, auth_key);

    // Normal 1 kHz LiDAR + IMU batch (500 records)
    let batch = engine
        .execute_step3_soa_telemetry_ingest(500)
        .expect("batch ingest");
    assert_eq!(batch.col0_lidar_offset, 0x0040);
    assert_eq!(batch.col1_imu_accel_offset, 0x1000);
    assert_eq!(batch.col2_imu_gyro_offset, 0x1FC0);
    assert_eq!(batch.count, 500);

    // Misaligned column offset triggers SoaAlignmentFault
    let misaligned_err = hyperii_hds_hnr::iot_lifecycle::SoaTelemetryBatch::new_verified(
        1_700_000_000,
        100,
        0x0042, // Not 64B aligned!
        0x1F80,
        0x2F40,
        16384,
    );
    assert!(matches!(
        misaligned_err,
        Err(IotLifecycleError::SoaAlignmentFault {
            column_offset: 0x0042
        })
    ));

    // Overlapping span triggers SoaMemoryOverlap
    let overlap_err = hyperii_hds_hnr::iot_lifecycle::SoaTelemetryBatch::new_verified(
        1_700_000_000,
        2000, // 2000 * 8 = 16000 bytes, collides with col1!
        0x0040,
        0x1000,
        0x2F40,
        32768,
    );
    assert!(matches!(
        overlap_err,
        Err(IotLifecycleError::SoaMemoryOverlap { .. })
    ));
}

#[test]
fn integration_stage73_descriptor_wire_codec_and_16_point_tamper_matrix() {
    let gw = HgeiV3([0x88; 32]);
    let robot = HgeiV3([0x99; 32]);
    let auth_key = [0xBB; 32];
    let flight_root = [0xEE; 32];
    let soa_hash = [0xFF; 32];

    let desc = IndustrialIotLifecycleDescriptor::new_signed(
        FLAG_PAWR_DISCOVERED | FLAG_MAHE_HANDSHAKE_VERIFIED,
        250,
        1000,
        3,
        1504,
        1_700_000_123_456,
        gw,
        robot,
        flight_root,
        soa_hash,
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &IOT_LIFECYCLE_MAGIC);

    // 16-point tamper rejection matrix
    for offset in [
        0, 4, 5, 6, 8, 10, 12, 16, 24, 56, 88, 120, 152, 175, 176, 207,
    ] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            IndustrialIotLifecycleDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must fail MAC verification"
        );
    }
}
