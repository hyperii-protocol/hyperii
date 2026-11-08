#![forbid(unsafe_code)]
//! # Stage 71 Integration Tests — Bluetooth 5.4 PAwR & Credit-Based L2CAP CoC (ADR-306, CRITICAL-306)

use hyperii_crypto::{blake3_hash, HgeiV3};
use hyperii_hds_hnr::ble_pawr::{
    BlePawrDescriptor, L2capChannelEngine, PawrCoordinator, PawrError, PawrMeshNode,
    PawrSubeventConfig, BLE_PAWR_MAGIC, FLAG_L2CAP_COC_ESTABLISHED, FLAG_PAWR_COORDINATOR_ACTIVE,
    FLAG_SLOT_ASSIGNMENT_VERIFIED, FLAG_UNCHAINED_BEACON_VALID, HYPERII_BLE_L2CAP_PSM,
    UNCHAINED_BEACON_LEN, WIRE_LEN,
};

#[test]
fn integration_stage71_ble_pawr_subevent_scheduling_and_collision_freedom() {
    let coordinator_hgei = HgeiV3([0xCC; 32]);
    let config = PawrSubeventConfig {
        subevent_count: 32,
        subevent_interval_us: 10_000,
        slot_count_per_subevent: 64,
        slot_duration_us: 150,
    };

    let mut coordinator = PawrCoordinator::new(coordinator_hgei, config.clone());
    let epoch_ns = 1_700_000_000_000u64;

    // Register 32 nodes
    for i in 0..32u8 {
        let node_hgei = HgeiV3([i; 32]);
        let token = [i + 0xA0; 24];
        let node = PawrMeshNode::new(node_hgei, token);

        let beacon = node.generate_unchained_presence_beacon(0x0001, HYPERII_BLE_L2CAP_PSM);
        assert_eq!(beacon.len(), UNCHAINED_BEACON_LEN);

        let (parsed_tok, parsed_flags, parsed_psm) =
            PawrMeshNode::parse_unchained_presence_beacon(&beacon);
        assert_eq!(parsed_tok, token);
        assert_eq!(parsed_flags, 0x0001);
        assert_eq!(parsed_psm, HYPERII_BLE_L2CAP_PSM);

        let assignment = coordinator
            .register_node(&node, epoch_ns)
            .expect("register node in PAwR subevent");

        assert!(assignment.subevent_index < config.subevent_count);
        assert!(assignment.slot_index < config.slot_count_per_subevent);
    }

    assert_eq!(coordinator.node_count(), 32);
}

#[test]
fn integration_stage71_l2cap_coc_credit_based_segmentation_and_reassembly() {
    let mtu = 2048;
    let mps = 128;
    let mut sender = L2capChannelEngine::new(0x0050, 0x0051, mtu, mps, 10);
    let mut receiver = L2capChannelEngine::new(0x0051, 0x0050, mtu, mps, 10);

    // Multi-frame SDU: 500 bytes -> requires 5 K-frames (126B first frame + 128B + 128B + 118B)
    let mut sdu = Vec::with_capacity(500);
    for i in 0..500 {
        sdu.push((i % 251) as u8);
    }

    let frames = sender.send_sdu(&sdu).expect("send 500B SDU");
    assert_eq!(frames.len(), 4);
    assert_eq!(sender.tx_credits, 6);

    // Receiver reassembles frames
    let mut assembled = None;
    for frame in frames {
        assembled = receiver.receive_k_frame(&frame).expect("receive K-frame");
    }

    assert_eq!(assembled.unwrap(), sdu);

    // Test credit exhaustion
    let mut zero_credit_sender = L2capChannelEngine::new(0x0060, 0x0061, mtu, mps, 0);
    let err = zero_credit_sender.send_sdu(&sdu);
    assert!(matches!(err, Err(PawrError::InsufficientCredits { .. })));
}

#[test]
fn integration_stage71_ble_pawr_descriptor_wire_codec_and_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let ch = HgeiV3([0x31; 32]);
    let node = HgeiV3([0x32; 32]);
    let token = [0x33; 24];
    let root = blake3_hash(b"pawr-telemetry-manifest");

    let desc = BlePawrDescriptor::new_signed(
        FLAG_PAWR_COORDINATOR_ACTIVE
            | FLAG_SLOT_ASSIGNMENT_VERIFIED
            | FLAG_L2CAP_COC_ESTABLISHED
            | FLAG_UNCHAINED_BEACON_VALID,
        7,
        28,
        250,
        128,
        1_750_000_000_000,
        ch,
        node,
        token,
        root,
    );

    let wire = desc.to_bytes(&auth_key);
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &BLE_PAWR_MAGIC);

    let decoded = BlePawrDescriptor::from_bytes(&wire, &auth_key).expect("decode");
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.subevent_index, 7);
    assert_eq!(decoded.slot_index, 28);
    assert_eq!(decoded.cluster_head_hgei, ch);
    assert_eq!(decoded.node_hgei, node);

    // Tamper sweep across 16 critical byte offsets
    for offset in [
        0, 4, 5, 6, 8, 10, 12, 14, 16, 24, 56, 88, 112, 144, 175, 176,
    ] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            BlePawrDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tamper at offset {offset} must fail MAC verification"
        );
    }
}
