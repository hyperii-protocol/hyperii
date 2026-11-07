//! Conformance and Invariant Tests for HyperII eBPF/XDP Hardware Acceleration Engine (Stage 29)

use hyperii_xdp::{
    XdpAction, XdpDropReason, XdpFilterEngine, XskSocketQueue, HNX_FLAG_SHORT_HEADER_MASK,
    HYPERII_DEFAULT_PORT,
};
use std::sync::Arc;

#[test]
fn integration_xdp_line_rate_filter_conformance() {
    let engine = XdpFilterEngine::new(HYPERII_DEFAULT_PORT);
    let queue0 = Arc::new(XskSocketQueue::new(0, 256));
    let queue1 = Arc::new(XskSocketQueue::new(1, 256));

    engine.bind_queue(0, queue0.clone());
    engine.bind_queue(1, queue1.clone());

    let dcid_a: u64 = 0x1122_3344_5566_7788;
    let dcid_b: u64 = 0x99aa_bbcc_ddee_ff00;

    engine.register_dcid(dcid_a, 0);
    engine.register_dcid(dcid_b, 1);

    // Construct valid packet A
    let mut pkt_a = [0u8; 32];
    pkt_a[0] = HNX_FLAG_SHORT_HEADER_MASK;
    pkt_a[1] = 0x01; // Path 1
    pkt_a[2..4].copy_from_slice(&2u16.to_le_bytes());
    pkt_a[4..12].copy_from_slice(&dcid_a.to_le_bytes());
    pkt_a[12..16].copy_from_slice(&100u32.to_le_bytes());

    // Construct valid packet B
    let mut pkt_b = [0u8; 32];
    pkt_b[0] = HNX_FLAG_SHORT_HEADER_MASK;
    pkt_b[1] = 0x02; // Path 2
    pkt_b[2..4].copy_from_slice(&2u16.to_le_bytes());
    pkt_b[4..12].copy_from_slice(&dcid_b.to_le_bytes());
    pkt_b[12..16].copy_from_slice(&200u32.to_le_bytes());

    // Ingest packet A -> Should route to Queue 0
    let (action_a, parsed_a) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &pkt_a, 1024);
    assert_eq!(action_a, XdpAction::Redirect { queue_id: 0 });
    assert_eq!(parsed_a.unwrap().dcid, dcid_a);

    // Ingest packet B -> Should route to Queue 1
    let (action_b, parsed_b) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &pkt_b, 2048);
    assert_eq!(action_b, XdpAction::Redirect { queue_id: 1 });
    assert_eq!(parsed_b.unwrap().dcid, dcid_b);

    // Verify Queue 0 ring has pkt A
    let mut q0_rx = queue0.rx_ring.write().unwrap();
    let desc_a = q0_rx.dequeue().expect("Pkt A in Queue 0");
    assert_eq!(desc_a.addr, 1024);
    assert_eq!(desc_a.len, 32);

    // Verify Queue 1 ring has pkt B
    let mut q1_rx = queue1.rx_ring.write().unwrap();
    let desc_b = q1_rx.dequeue().expect("Pkt B in Queue 1");
    assert_eq!(desc_b.addr, 2048);
    assert_eq!(desc_b.len, 32);

    // Verify Telemetry Snapshot
    let snap = engine.telemetry();
    assert_eq!(snap.rx_packets, 2);
    assert_eq!(snap.rx_bytes, 64);
    assert_eq!(snap.redirected_xsk, 2);
    assert_eq!(snap.dropped_unknown_dcid, 0);
}

#[test]
fn integration_xdp_dos_flood_suppression() {
    let engine = XdpFilterEngine::new(HYPERII_DEFAULT_PORT);

    // Simulate 10,000 random spoofed DCID attack packets
    for i in 0..10_000u64 {
        let mut attack_pkt = [0u8; 24];
        attack_pkt[0] = HNX_FLAG_SHORT_HEADER_MASK;
        attack_pkt[1] = 0x00;
        attack_pkt[2..4].copy_from_slice(&1u16.to_le_bytes());
        attack_pkt[4..12].copy_from_slice(&i.to_le_bytes()); // Unregistered spoofed DCID
        attack_pkt[12..16].copy_from_slice(&0u32.to_le_bytes());

        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &attack_pkt, i * 64);
        assert_eq!(action, XdpAction::Drop(XdpDropReason::UnregisteredDcid));
    }

    let snap = engine.telemetry();
    assert_eq!(snap.rx_packets, 10_000);
    assert_eq!(snap.dropped_unknown_dcid, 10_000);
    assert_eq!(snap.redirected_xsk, 0);
}
