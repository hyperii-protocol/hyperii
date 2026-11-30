//! Conformance and Invariant Tests for HyperII eBPF/XDP Hardware Acceleration Engine (Stage 34)

use hyperii_xdp::{
    BpfElfProgram, XdpAction, XdpDropReason, XdpFilterEngine, XskSocketQueue, ETHERNET_HEADER_LEN,
    HNX_FLAG_LONG_HEADER_MASK, HNX_FLAG_SHORT_HEADER_MASK, HNX_STAGE0_MIN_INITIAL_LEN,
    HYPERII_DEFAULT_PORT, IPV4_HEADER_MIN_LEN, UDP_HEADER_LEN,
};
use std::sync::Arc;

#[test]
fn integration_xdp_bpf_elf_attestation() {
    let prog = BpfElfProgram::load_embedded().expect("Failed to parse embedded BPF ELF filter");
    assert_eq!(prog.machine, 247); // EM_BPF
    assert_eq!(prog.license, "Dual BSD/GPL");
    assert!(!prog.instructions.is_empty());
    assert_eq!(prog.maps.len(), 3);

    // Verify cryptographic SHA-256 and BLAKE3 digests are non-zero and match
    assert_eq!(
        prog.sha256_hex(),
        "a157b08a08918e79bcea214c10efc0d4ae75ee26d7ad06e33740e6fc822c3116"
    );
    assert_eq!(prog.blake3_digest.len(), 32);
    assert!(!prog.blake3_hex().is_empty());

    // Verify sections present: xdp, license, maps
    let section_names: Vec<&str> = prog.sections.iter().map(|s| s.name.as_str()).collect();
    assert!(section_names.contains(&"xdp"));
    assert!(section_names.contains(&"license"));
    assert!(section_names.contains(&"maps"));
}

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

    // Construct valid packet A (Big-Endian wire format per HnxShortHeaderV3)
    let mut pkt_a = [0u8; 32];
    pkt_a[0] = HNX_FLAG_SHORT_HEADER_MASK;
    pkt_a[1] = 0x01; // Path 1
    pkt_a[2..4].copy_from_slice(&2u16.to_be_bytes());
    pkt_a[4..12].copy_from_slice(&dcid_a.to_be_bytes());
    pkt_a[12..16].copy_from_slice(&100u32.to_be_bytes());

    // Construct valid packet B (Big-Endian wire format per HnxShortHeaderV3)
    let mut pkt_b = [0u8; 32];
    pkt_b[0] = HNX_FLAG_SHORT_HEADER_MASK;
    pkt_b[1] = 0x02; // Path 2
    pkt_b[2..4].copy_from_slice(&2u16.to_be_bytes());
    pkt_b[4..12].copy_from_slice(&dcid_b.to_be_bytes());
    pkt_b[12..16].copy_from_slice(&200u32.to_be_bytes());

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

    // Malformed packets (< 16B, bad header form bits 0b00, reserved PN length 0b11) dropped at line rate
    let (act_short, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &[0x40; 15], 0);
    assert_eq!(act_short, XdpAction::Drop(XdpDropReason::PayloadTooShort));
    let (act_bad_form, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &[0x00; 24], 0);
    assert_eq!(act_bad_form, XdpAction::Drop(XdpDropReason::InvalidFlags));
    let mut reserved_pn = pkt_a;
    reserved_pn[0] |= 0b0000_1100; // Reserved PN length bits 0b11
    let (act_res_pn, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &reserved_pn, 0);
    assert_eq!(act_res_pn, XdpAction::Drop(XdpDropReason::InvalidFlags));
    assert_eq!(engine.telemetry().dropped_malformed, 3);
}

#[test]
fn integration_xdp_dos_flood_suppression() {
    let engine = XdpFilterEngine::new(HYPERII_DEFAULT_PORT);

    // Simulate 10,000 random spoofed DCID attack packets
    for i in 0..10_000u64 {
        let mut attack_pkt = [0u8; 24];
        attack_pkt[0] = HNX_FLAG_SHORT_HEADER_MASK;
        attack_pkt[1] = 0x00;
        attack_pkt[2..4].copy_from_slice(&1u16.to_be_bytes());
        attack_pkt[4..12].copy_from_slice(&i.to_be_bytes()); // Unregistered spoofed DCID
        attack_pkt[12..16].copy_from_slice(&0u32.to_be_bytes());

        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &attack_pkt, i * 64);
        assert_eq!(action, XdpAction::Drop(XdpDropReason::UnregisteredDcid));
    }

    let snap = engine.telemetry();
    assert_eq!(snap.rx_packets, 10_000);
    assert_eq!(snap.dropped_unknown_dcid, 10_000);
    assert_eq!(snap.redirected_xsk, 0);
}

#[test]
fn integration_xdp_stage0_amplification_drop() {
    let engine = XdpFilterEngine::new(HYPERII_DEFAULT_PORT);

    // 1. Initial packet with only 64 bytes -> MUST be dropped at line rate
    let mut undersized_initial = [0u8; 64];
    undersized_initial[0] = HNX_FLAG_LONG_HEADER_MASK;
    let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &undersized_initial, 0);
    assert_eq!(
        action,
        XdpAction::Drop(XdpDropReason::Stage0InitialUnder1200Bytes)
    );

    // 2. Initial packet padded to 1200 bytes -> Passed to handshake stack
    let mut padded_initial = vec![0u8; HNX_STAGE0_MIN_INITIAL_LEN];
    padded_initial[0] = HNX_FLAG_LONG_HEADER_MASK;
    let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &padded_initial, 0);
    assert_eq!(action, XdpAction::Pass);

    let snap = engine.telemetry();
    assert_eq!(snap.dropped_stage0, 1);
    assert_eq!(snap.passed_legacy, 1);
}

#[test]
fn integration_xdp_full_ethernet_frame_inspection() {
    let engine = XdpFilterEngine::new(HYPERII_DEFAULT_PORT);
    let queue0 = Arc::new(XskSocketQueue::new(0, 64));
    engine.bind_queue(0, queue0.clone());

    let test_dcid = 0xdead_beef_cafe_babe_u64;
    engine.register_dcid(test_dcid, 0);

    // Construct valid Ethernet + IPv4 + UDP + HNX Short Header frame
    let total_len = ETHERNET_HEADER_LEN + IPV4_HEADER_MIN_LEN + UDP_HEADER_LEN + 16;
    let mut frame = vec![0u8; total_len];

    // Ethernet: EtherType = IPv4 (0x0800)
    frame[12] = 0x08;
    frame[13] = 0x00;

    // IPv4: IHL = 5 (20 bytes), Protocol = UDP (17)
    let ip_start = ETHERNET_HEADER_LEN;
    frame[ip_start] = 0x45; // Version 4, IHL 5
    frame[ip_start + 9] = 17; // IPPROTO_UDP

    // UDP: Destination Port = 8080 (0x1f90)
    let udp_start = ip_start + IPV4_HEADER_MIN_LEN;
    frame[udp_start + 2..udp_start + 4].copy_from_slice(&8080u16.to_be_bytes());

    // HNX Payload:
    let hnx_start = udp_start + UDP_HEADER_LEN;
    frame[hnx_start] = HNX_FLAG_SHORT_HEADER_MASK;
    frame[hnx_start + 1] = 0; // Path 0
    frame[hnx_start + 2..hnx_start + 4].copy_from_slice(&1u16.to_be_bytes());
    frame[hnx_start + 4..hnx_start + 12].copy_from_slice(&test_dcid.to_be_bytes());
    frame[hnx_start + 12..hnx_start + 16].copy_from_slice(&99u32.to_be_bytes());

    // Inspect full L2 frame
    let (action, parsed) = engine.inspect_ethernet_frame(&frame, 4096);
    assert_eq!(action, XdpAction::Redirect { queue_id: 0 });
    assert_eq!(parsed.unwrap().dcid, test_dcid);

    // Verify non-UDP frame is passed to legacy stack
    frame[ip_start + 9] = 6; // TCP
    let (action_tcp, _) = engine.inspect_ethernet_frame(&frame, 8192);
    assert_eq!(action_tcp, XdpAction::Pass);
}
