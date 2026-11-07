//! Stage 40: 100 Mpps Line-Rate Stress Gate & Batch Hardware NIC Bypass Integration Tests (ADR-326)

use hyperii_xdp::stress::{Xdp100MppsStressHarness, XdpBatchEngine, XdpPacketBatch};
use hyperii_xdp::{
    XdpAction, XdpDropReason, HNX_FLAG_LONG_HEADER_MASK, HNX_FLAG_SHORT_HEADER_MASK,
    HNX_STAGE0_MIN_INITIAL_LEN, HYPERII_DEFAULT_PORT,
};
use std::sync::atomic::Ordering;

#[test]
fn integration_stage40_multi_queue_rss_steering_and_affinity() {
    let num_queues = 8;
    let engine = XdpBatchEngine::new(HYPERII_DEFAULT_PORT, num_queues, 1024);

    let mut batch = XdpPacketBatch::with_capacity(64);
    // Insert 64 packets with distinct DCIDs
    for i in 0..64 {
        let mut pkt = [0u8; 32];
        pkt[0] = HNX_FLAG_SHORT_HEADER_MASK;
        pkt[1] = 0x01; // path_id
        pkt[2] = 0x00; // flags
        pkt[3] = 0x00;
        let dcid = 0x1111_2222_3333_4444u64.wrapping_add((i as u64) * 0x1000);
        pkt[4..12].copy_from_slice(&dcid.to_be_bytes());
        pkt[12..16].copy_from_slice(&(i as u32).to_be_bytes());
        batch.push(HYPERII_DEFAULT_PORT, &pkt, (i * 64) as u64);
    }

    let result = engine.inspect_batch(&batch);
    assert_eq!(result.total_packets(), 64);
    assert_eq!(result.dropped_count, 0);
    assert_eq!(result.redirected_count, 64);
    assert_eq!(result.passed_count, 0);

    // Verify socket queues actually received the ring-buffer descriptors across multiple queues
    let mut non_empty_queues = 0;
    for q in &engine.cluster.queues {
        if let Ok(rx) = q.rx_ring.try_read() {
            if !rx.is_empty() {
                non_empty_queues += 1;
            }
        }
    }
    assert!(
        non_empty_queues > 1,
        "RSS multi-queue steering should distribute descriptors across multiple queues, got {}",
        non_empty_queues
    );

    // Verify per-queue rx counters
    let total_counter: u64 = engine
        .cluster
        .rx_counters
        .iter()
        .map(|c| c.load(Ordering::Relaxed))
        .sum();
    assert_eq!(total_counter, 64);
}

#[test]
fn integration_stage40_batch_burst_anti_dos_suppression() {
    let engine = XdpBatchEngine::new(HYPERII_DEFAULT_PORT, 4, 512);
    let mut batch = XdpPacketBatch::with_capacity(8);

    // 1. Valid short-header packet (Redirect)
    let mut pkt_valid = [0u8; 32];
    pkt_valid[0] = HNX_FLAG_SHORT_HEADER_MASK;
    pkt_valid[4..12].copy_from_slice(&0xcafe_babe_dead_beef_u64.to_be_bytes());
    batch.push(HYPERII_DEFAULT_PORT, &pkt_valid, 0);

    // 2. Truncated short-header packet < 16 bytes (Drop)
    let pkt_short = [0x40u8; 10];
    batch.push(HYPERII_DEFAULT_PORT, &pkt_short, 64);

    // 3. Stage-0 Initial packet that is UNDER 1200 bytes (Anti-amplification Drop)
    let mut pkt_amp = [0u8; 800];
    pkt_amp[0] = HNX_FLAG_LONG_HEADER_MASK;
    batch.push(HYPERII_DEFAULT_PORT, &pkt_amp, 128);

    // 4. Valid Stage-0 Initial packet >= 1200 bytes (Pass to slow path)
    let mut pkt_stage0_valid = [0u8; HNX_STAGE0_MIN_INITIAL_LEN];
    pkt_stage0_valid[0] = HNX_FLAG_LONG_HEADER_MASK;
    batch.push(HYPERII_DEFAULT_PORT, &pkt_stage0_valid, 1024);

    // 5. Invalid bitmask neither short nor long (Drop)
    let pkt_invalid_mask = [0x00u8; 32];
    batch.push(HYPERII_DEFAULT_PORT, &pkt_invalid_mask, 2500);

    // 6. Non-HyperII port packet (Pass to legacy kernel stack)
    let pkt_non_hyperii = [0x40u8; 32];
    batch.push(80, &pkt_non_hyperii, 3000);

    assert_eq!(batch.len(), 6);
    let result = engine.inspect_batch(&batch);

    assert_eq!(result.total_packets(), 6);
    assert_eq!(result.redirected_count, 1);
    assert_eq!(result.dropped_count, 3);
    assert_eq!(result.passed_count, 2);

    // Verify individual decisions
    match result.actions[0] {
        XdpAction::Redirect { queue_id } => assert!(queue_id < 4),
        _ => panic!("Packet 0 should be Redirected"),
    }
    assert_eq!(
        result.actions[1],
        XdpAction::Drop(XdpDropReason::PayloadTooShort)
    );
    assert_eq!(
        result.actions[2],
        XdpAction::Drop(XdpDropReason::Stage0InitialUnder1200Bytes)
    );
    assert_eq!(result.actions[3], XdpAction::Pass);
    assert_eq!(
        result.actions[4],
        XdpAction::Drop(XdpDropReason::InvalidFlags)
    );
    assert_eq!(result.actions[5], XdpAction::Pass);

    // Verify engine telemetry updated
    let telem = engine.base_engine.raw_telemetry();
    assert_eq!(telem.rx_packets.load(Ordering::Relaxed), 6);
    assert_eq!(telem.redirected_xsk.load(Ordering::Relaxed), 1);
    assert_eq!(telem.dropped_malformed.load(Ordering::Relaxed), 3);
    assert_eq!(telem.passed_legacy.load(Ordering::Relaxed), 2);
}

#[test]
fn integration_stage40_100mpps_line_rate_stress_gate() {
    let report = Xdp100MppsStressHarness::run_stress(100_000, 4);

    assert!(report.total_packets >= 100_000);
    assert_eq!(report.num_queues, 4);
    assert!(report.elapsed_s > 0.0);

    // In debug mode, verify >= 1.0 Mpps; in release mode, verify >= 35.0 Mpps
    let min_expected = if cfg!(debug_assertions) { 1.0 } else { 35.0 };
    assert!(
        report.throughput_mpps >= min_expected,
        "Line-rate benchmark fell below threshold: got {:.2} Mpps, expected at least {:.2} Mpps",
        report.throughput_mpps,
        min_expected
    );

    // Verify line rate Gbps estimates are positive
    assert!(report.wire_rate_64b_gbps > 0.0);
    assert!(report.wire_rate_1500b_gbps > 0.0);
    assert!(report.passed_line_rate_gate);
}
