//! HyperII v3.0 Stage 49 Integration Tests: Predictive Topology Auto-Tuning & Autonomous Byzantine Eviction (`ADR-335`)

#![forbid(unsafe_code)]

use hyperii_hds_hnr::topology_forecast::{
    EvictionReason, ForecastError, PredictiveTopologyEngine, RouteHealthStatus,
    TopologyForecastDescriptor,
};

#[test]
fn integration_stage49_haversine_speed_of_light_floor_and_ewma() {
    let mut engine = PredictiveTopologyEngine::new();
    let route_id = [0x49u8; 32];
    let auth_key = [0x55u8; 32];

    // Transpacific Route: IAD-US01 (Washington DC) to NRT-JP01 (Tokyo)
    // Distance ~10,900 km -> Theoretical optical fiber floor: 10,900 * 10 µs = 109,000 µs (109.0 ms)
    engine.register_route(route_id, *b"IAD-US01", *b"NRT-JP01", 10_900, 10);
    assert_eq!(engine.total_routes(), 1);

    // Test 1: Physically impossible sample (< 109,000 µs) violates optical speed of light in silica glass
    let impossible_res = engine.ingest_sample(&route_id, 80_000, false);
    assert!(impossible_res.is_err());
    match impossible_res {
        Err(ForecastError::PhysicalImpossibility(msg)) => {
            assert!(msg.contains("violates optical speed-of-light"));
        }
        other => panic!("Expected PhysicalImpossibility, got {:?}", other),
    }

    // Verify route was immediately marked ByzantineEvicted due to speed of light violation
    let desc_spoofed = engine
        .generate_forecast_descriptor(&route_id, 1_000_000, &auth_key)
        .expect("descriptor generation succeeds");
    assert_eq!(
        desc_spoofed.health_status,
        RouteHealthStatus::ByzantineEvicted
    );
    assert_eq!(
        desc_spoofed.eviction_reason,
        EvictionReason::SpeedOfLightViolation
    );

    // Test 2: Healthy Transatlantic Route: IAD-US01 to FRA-DE01 (6,200 km, floor 62,000 µs)
    let transatlantic_id = [0x50u8; 32];
    engine.register_route(transatlantic_id, *b"IAD-US01", *b"FRA-DE01", 6200, 20);

    for i in 0..50 {
        // Normal trans-Atlantic optical latency: ~72 ms with minor noise (+- 2 ms)
        let sample_rtt = 72_000 + ((i * 137) % 3000) as u64;
        let (status, reason) = engine
            .ingest_sample(&transatlantic_id, sample_rtt, false)
            .unwrap();
        assert_eq!(status, RouteHealthStatus::Healthy);
        assert_eq!(reason, EvictionReason::None);
    }

    let desc_healthy = engine
        .generate_forecast_descriptor(&transatlantic_id, 1_500_000, &auth_key)
        .expect("descriptor generation succeeds");
    assert_eq!(desc_healthy.health_status, RouteHealthStatus::Healthy);
    assert_eq!(desc_healthy.eviction_reason, EvictionReason::None);
    assert!(desc_healthy.smoothed_rtt_us >= 72_000);
    assert!(desc_healthy.smoothed_rtt_us <= 76_000);
    assert!(desc_healthy.quality_score > 800);
    assert!(desc_healthy.verify_mac(&auth_key));
}

#[test]
fn integration_stage49_byzantine_route_eviction_and_peering_fence_advancement() {
    let mut engine = PredictiveTopologyEngine::new();
    let route_id = [0x51u8; 32];
    let auth_key = [0x66u8; 32];

    // Regional Route: FRA-DE01 (Frankfurt) to LHR-GB01 (London)
    // Distance ~650 km -> Theoretical floor: 6,500 µs (6.5 ms)
    let initial_fence = 100u64;
    engine.register_route(route_id, *b"FRA-DE01", *b"LHR-GB01", 650, initial_fence);

    // Establish stable baseline at 8,000 µs (8 ms) with negligible variance
    for _ in 0..30 {
        engine.ingest_sample(&route_id, 8_000, false).unwrap();
    }

    let desc_baseline = engine
        .generate_forecast_descriptor(&route_id, 2_000_000, &auth_key)
        .unwrap();
    assert_eq!(desc_baseline.health_status, RouteHealthStatus::Healthy);
    assert_eq!(desc_baseline.lease_fence_epoch, initial_fence);

    // Incur persistent 3-sigma latency degradation (e.g. 80 ms vs 8 ms baseline)
    // Sample 1: first anomaly -> Degraded
    let (s1, r1) = engine.ingest_sample(&route_id, 80_000, false).unwrap();
    assert_eq!(s1, RouteHealthStatus::Degraded);
    assert_eq!(r1, EvictionReason::None);

    // Sample 2: second anomaly -> Degraded
    let (s2, r2) = engine.ingest_sample(&route_id, 85_000, false).unwrap();
    assert_eq!(s2, RouteHealthStatus::Degraded);
    assert_eq!(r2, EvictionReason::None);

    // Sample 3: third anomaly -> ByzantineEvicted (JitterSpike3Sigma)
    let (s3, r3) = engine.ingest_sample(&route_id, 92_000, false).unwrap();
    assert_eq!(s3, RouteHealthStatus::ByzantineEvicted);
    assert_eq!(r3, EvictionReason::JitterSpike3Sigma);

    // Verify fence epoch was monotonically incremented (ADR-310 FLIP epoch fencing)
    let desc_evicted = engine
        .generate_forecast_descriptor(&route_id, 2_100_000, &auth_key)
        .unwrap();
    assert_eq!(
        desc_evicted.health_status,
        RouteHealthStatus::ByzantineEvicted
    );
    assert_eq!(
        desc_evicted.eviction_reason,
        EvictionReason::JitterSpike3Sigma
    );
    assert_eq!(desc_evicted.lease_fence_epoch, initial_fence + 1);
    assert_eq!(desc_evicted.quality_score, 0);
    assert!(desc_evicted.verify_mac(&auth_key));
}

#[test]
fn integration_stage49_160_byte_wire_codec_and_tamper_rejection() {
    let route_id = [0x52u8; 32];
    let auth_key = [0x88u8; 32];

    let desc = TopologyForecastDescriptor::new_signed(
        route_id,
        *b"FRA-DE01",
        *b"CDG-FR01",
        450,
        4_500,
        5_200,
        180_000,
        15,  // 0.15% packet drop rate
        935, // Link Quality Score
        RouteHealthStatus::Healthy,
        EvictionReason::None,
        50,
        3_000_000,
        &auth_key,
    );

    // Invariant: Fixed wire length must be exactly 160 bytes
    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), TopologyForecastDescriptor::WIRE_LEN);

    // Roundtrip codec verification
    let decoded =
        TopologyForecastDescriptor::from_wire_bytes(&wire).expect("wire parsing succeeds");
    assert_eq!(decoded.route_id, route_id);
    assert_eq!(decoded.ingress_pop, *b"FRA-DE01");
    assert_eq!(decoded.egress_pop, *b"CDG-FR01");
    assert_eq!(decoded.distance_km, 450);
    assert_eq!(decoded.theoretical_floor_us, 4_500);
    assert_eq!(decoded.smoothed_rtt_us, 5_200);
    assert_eq!(decoded.jitter_variance_us2, 180_000);
    assert_eq!(decoded.loss_basis_points, 15);
    assert_eq!(decoded.quality_score, 935);
    assert_eq!(decoded.health_status, RouteHealthStatus::Healthy);
    assert_eq!(decoded.eviction_reason, EvictionReason::None);
    assert_eq!(decoded.lease_fence_epoch, 50);
    assert_eq!(decoded.timestamp_hlc, 3_000_000);
    assert!(decoded.verify_mac(&auth_key));

    // Tamper test 1: Corrupted wire magic prefix
    let mut corrupt_magic = wire;
    corrupt_magic[0] ^= 0x55;
    assert_eq!(
        TopologyForecastDescriptor::from_wire_bytes(&corrupt_magic),
        Err(ForecastError::InvalidMagic)
    );

    // Tamper test 2: Corrupted reserved padding bytes
    let mut corrupt_padding = wire;
    corrupt_padding[94] = 0xFF;
    assert_eq!(
        TopologyForecastDescriptor::from_wire_bytes(&corrupt_padding),
        Err(ForecastError::InvalidMagic)
    );

    // Tamper test 3: Corrupted authorization MAC
    let mut corrupt_mac = wire;
    corrupt_mac[150] ^= 0x01;
    let decoded_tampered_mac =
        TopologyForecastDescriptor::from_wire_bytes(&corrupt_mac).expect("wire decodes");
    assert!(!decoded_tampered_mac.verify_mac(&auth_key));
}
