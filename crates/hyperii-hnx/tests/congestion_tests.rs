#![forbid(unsafe_code)]
//! # Stage 65 Integration Tests: Pluggable Congestion Control Engine (ADR-351, ADR-017)

use hyperii_hnx::congestion::{
    BbrV3Controller, CongestionAlgorithm, CongestionError, CongestionTelemetryDescriptor,
    Gradient2Controller, PathCongestionManager, ALGO_BBR_V3, ALGO_L4S_PRAGUE, CONGESTION_MAGIC,
    FLAG_GRADIENT_THROTTLED, FLAG_PACING_ACTIVE, WIRE_LEN,
};

#[test]
fn integration_stage65_bbrv3_pacing_and_bandwidth_delay_product() {
    let mut bbr = BbrV3Controller::new(50_000_000, 25_000_000); // 50 Mbps, 25ms initial RTT
    let initial_bdp = bbr.compute_bdp();
    assert_eq!(initial_bdp, 156_250); // 50Mbps * 0.025s / 8 = 156.25 KB

    // ACK arrives indicating network improved to 100 Mbps, 10ms RTT
    bbr.on_ack(125_000, 10_000_000);
    assert_eq!(bbr.compute_bdp(), 125_000); // 100Mbps * 0.010s / 8 = 125 KB
    assert!(bbr.compute_cwnd() >= 250_000); // CWND >= 2 * BDP
    assert!(bbr.compute_pacing_rate() >= 125_000_000); // Pacing rate >= 1.25 * 100Mbps
}

#[test]
fn integration_stage65_gradient2_adaptive_concurrency_load_shedding() {
    let mut g2 = Gradient2Controller::new(100);

    // Initial warm-up under baseline 5ms latency
    g2.update_latency(5_000);
    assert!((g2.compute_gradient() - 1.0).abs() < 1e-4);

    // 10 concurrent requests admitted without shed
    for _ in 0..10 {
        assert!(g2.check_admission(true).is_ok());
    }
    assert_eq!(g2.active_requests(), 10);
    for _ in 0..10 {
        g2.on_request_complete();
    }
    assert_eq!(g2.active_requests(), 0);

    // Server CPU / DB saturation pushes latency to 12ms (gradient < 0.80)
    for _ in 0..5 {
        g2.update_latency(12_000);
    }
    let grad = g2.compute_gradient();
    assert!(grad < 0.80);

    // Bulk request is shed
    let bulk_res = g2.check_admission(true);
    assert!(matches!(
        bulk_res,
        Err(CongestionError::QueueShedTriggered { .. })
    ));

    // Interactive RPC is still admitted because gradient > 0.50
    let rpc_res = g2.check_admission(false);
    assert!(rpc_res.is_ok());
    g2.on_request_complete();
}

#[test]
fn integration_stage65_per_path_congestion_isolation_and_192b_wire_codec() {
    let auth_key = [0x65u8; 32];
    let mut mgr = PathCongestionManager::new();

    // Verify Path 0 vs Path 1 isolation
    {
        let p0 = mgr.get_or_create(0);
        p0.on_ack(1_000_000, 5_000_000); // fast 5ms fiber path
    }
    {
        let p1 = mgr.get_or_create(1);
        p1.on_ack(50_000, 80_000_000); // slower 80ms mobile path
    }

    let bdp0 = mgr.get_or_create(0).compute_bdp();
    let bdp1 = mgr.get_or_create(1).compute_bdp();
    assert_ne!(bdp0, bdp1);

    // Algorithm selection
    let algo = CongestionAlgorithm::from_u8(ALGO_L4S_PRAGUE).expect("Valid algo");
    assert_eq!(algo, CongestionAlgorithm::L4sPrague);

    // Canonical 192-byte wire descriptor roundtrip
    let desc = CongestionTelemetryDescriptor::new_signed(
        0, // path_id
        ALGO_BBR_V3,
        FLAG_PACING_ACTIVE | FLAG_GRADIENT_THROTTLED,
        1,
        1_000_000_000, // 1 Gbps
        5_000_000,     // 5ms
        125_000,
        250_000,
        1_250_000_000,
        7800, // 0.78 gradient
        4_800_000,
        0,
        0,
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &CONGESTION_MAGIC);

    let parsed = CongestionTelemetryDescriptor::from_bytes(&wire, &auth_key)
        .expect("honest wire descriptor must decode");
    assert_eq!(parsed.path_id, 0);
    assert_eq!(parsed.btl_bw_bps, 1_000_000_000);
    assert_eq!(parsed.gradient_scaled, 7800);

    // Tamper detection
    let mut tampered = wire;
    tampered[48] ^= 0x01; // flip bit in pacing rate
    let err = CongestionTelemetryDescriptor::from_bytes(&tampered, &auth_key)
        .expect_err("tampered descriptor must be rejected");
    assert_eq!(err, CongestionError::MacVerificationFailed);
}
