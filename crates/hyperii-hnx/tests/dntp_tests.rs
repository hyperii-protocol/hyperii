#![forbid(unsafe_code)]
//! # Stage 63 Integration Tests: Deterministic Network Time Protocol (DNTP) (ADR-349, Feature F21)

use hyperii_crypto::HgeiV3;
use hyperii_hnx::dntp::{
    DntpClockEngine, DntpError, DntpSyncDescriptor, MonotonicEpochFence, PtpTimestampRecord,
    DNTP_SYNC_MAGIC, FLAG_EPOCH_FENCE_ADVANCED, FLAG_JITTER_SMOOTHED, FLAG_PTP_HARDWARE_TIMESTAMP,
    WIRE_LEN,
};

#[test]
fn integration_stage63_dntp_symmetric_ptp_sync_and_skew_compensation() {
    let auth_key = [0x63u8; 32];
    let client_hgei = HgeiV3([0x01; 32]);
    let server_hgei = HgeiV3([0x02; 32]);

    // 1. Simulate 4-timestamp PTP exchange where client clock is ahead by 150 microseconds (150,000 ns)
    // One-way delay = 2,500 ns.
    // Client egress t1: 1,000,000 ns
    // Server ingress t2: 1,000,000 + 2,500 - 150,000 = 852,500 ns
    // Server egress t3: 860,000 ns
    // Client ingress t4: 860,000 + 2,500 + 150,000 = 1,012,500 ns
    let sample = PtpTimestampRecord {
        t1_egress: 1_000_000,
        t2_ingress: 852_500,
        t3_egress: 860_000,
        t4_ingress: 1_012_500,
    };

    let (offset, rtd) = sample.compute_offset_and_delay();
    assert_eq!(offset, -150_000); // client is 150us ahead, so offset to adjust is -150us
    assert_eq!(rtd, 5_000); // 2 * 2500ns = 5000ns round-trip delay

    // 2. Build signed wire descriptor
    let desc = DntpSyncDescriptor::new_signed(
        FLAG_PTP_HARDWARE_TIMESTAMP | FLAG_EPOCH_FENCE_ADVANCED,
        500,
        1,
        client_hgei,
        server_hgei,
        sample.t1_egress,
        sample.t2_ingress,
        sample.t3_egress,
        sample.t4_ingress,
        offset,
        rtd,
        100,
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &DNTP_SYNC_MAGIC);

    // 3. Verify codec roundtrip
    let parsed = DntpSyncDescriptor::from_bytes(&wire, &auth_key)
        .expect("honest wire descriptor must verify successfully");
    assert_eq!(parsed.epoch_id, 500);
    assert_eq!(parsed.calculated_offset_ns, -150_000);
    assert_eq!(parsed.round_trip_delay_ns, 5_000);
}

#[test]
fn integration_stage63_monotonic_epoch_fence_lease_invariants() {
    let mut fence = MonotonicEpochFence::new(1, 10_000_000_000); // Epoch 1, 10.000s
    let initial_token = fence.current_fence_token();
    assert!(initial_token > 0);

    // Valid lease within active epoch
    assert!(fence.validate_lease(1, 10_005_000_000, 10_001_000_000));
    // Expired lease
    assert!(!fence.validate_lease(1, 10_005_000_000, 10_006_000_000));
    // Wrong epoch
    assert!(!fence.validate_lease(2, 10_005_000_000, 10_001_000_000));

    // Advance to Epoch 2 with forward time advancement
    let next_token = fence
        .advance_epoch(2, 10_010_000_000, 50_000)
        .expect("epoch advancement must succeed");
    assert_eq!(next_token, initial_token + 1);
    assert_eq!(fence.current_epoch(), 2);

    // Old epoch lease is immediately invalid under Epoch 2
    assert!(!fence.validate_lease(1, 10_015_000_000, 10_011_000_000));

    // Backward time jump attempt must be rejected
    let non_mono_err = fence
        .advance_epoch(3, 10_009_000_000, 0)
        .expect_err("backward time drift must fail");
    match non_mono_err {
        DntpError::NonMonotonicTimeDrift { .. } => (),
        other => panic!("expected NonMonotonicTimeDrift, got {other:?}"),
    }
}

#[test]
fn integration_stage63_dntp_outlier_rejection_and_nano_jitter_smoothing() {
    let base_t1 = 1_000_000u64;

    // Normal samples with ~20ns RTD
    let s1 = PtpTimestampRecord {
        t1_egress: base_t1,
        t2_ingress: base_t1 + 10,
        t3_egress: base_t1 + 100,
        t4_ingress: base_t1 + 120, // rtd = 20
    };
    let s2 = PtpTimestampRecord {
        t1_egress: base_t1 + 1000,
        t2_ingress: base_t1 + 1011,
        t3_egress: base_t1 + 1100,
        t4_ingress: base_t1 + 1121, // rtd = 21
    };
    let s3 = PtpTimestampRecord {
        t1_egress: base_t1 + 2000,
        t2_ingress: base_t1 + 2009,
        t3_egress: base_t1 + 2100,
        t4_ingress: base_t1 + 2119, // rtd = 19
    };
    // Severe anomaly: route detour causing 500ns RTD
    let outlier = PtpTimestampRecord {
        t1_egress: base_t1 + 3000,
        t2_ingress: base_t1 + 3250,
        t3_egress: base_t1 + 3300,
        t4_ingress: base_t1 + 3800, // rtd = 550
    };

    let dataset = vec![s1, s2, outlier, s3];
    let filtered = DntpClockEngine::filter_outliers(&dataset)
        .expect("outlier filter should retain healthy samples");

    assert_eq!(filtered.len(), 3);
    assert!(!filtered.contains(&outlier));

    // Test deterministic nano-jitter calculation across distinct agents
    let agent_a = HgeiV3([0x01; 32]);
    let agent_b = HgeiV3([0x02; 32]);
    let max_jitter = 1_000_000; // 1ms

    let jitter_a1 = DntpClockEngine::compute_decorrelated_nano_jitter(&agent_a, 10, max_jitter);
    let jitter_a2 = DntpClockEngine::compute_decorrelated_nano_jitter(&agent_a, 10, max_jitter);
    let jitter_b = DntpClockEngine::compute_decorrelated_nano_jitter(&agent_b, 10, max_jitter);

    // Deterministic for same inputs
    assert_eq!(jitter_a1, jitter_a2);
    assert!(jitter_a1 < max_jitter);
    // Distinct across nodes
    assert_ne!(jitter_a1, jitter_b);

    let auth_key = [0x77u8; 32];
    let desc = DntpSyncDescriptor::new_signed(
        FLAG_JITTER_SMOOTHED,
        10,
        99,
        agent_a,
        agent_b,
        s1.t1_egress,
        s1.t2_ingress,
        s1.t3_egress,
        s1.t4_ingress,
        0,
        20,
        jitter_a1,
        &auth_key,
    );
    assert_eq!(desc.jitter_bound_ns, jitter_a1);
}
