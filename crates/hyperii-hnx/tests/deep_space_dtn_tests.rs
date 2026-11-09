#![forbid(unsafe_code)]
//! Integration tests for Stage 120: Inter-Planetary Deep Space Optical Transport & Relativistic Disruption-Tolerant Synchronization

use hyperii_crypto::HgeiV3;
use hyperii_hnx::deep_space_dtn::{
    BundleChunkReceipt, ContactPlanWindowEntry, DeepSpaceDtnDescriptor, DeepSpaceDtnEngine,
    DeepSpaceDtnError, BASELINE_EARTH_MARS, BASELINE_EARTH_MOON, DEEP_SPACE_DTN_MAGIC,
    DEEP_SPACE_DTN_WIRE_LEN, MAX_DEEP_SPACE_DTN_LATENCY_NS,
};

fn sample_contact_windows(count: usize) -> Vec<ContactPlanWindowEntry> {
    (0..count)
        .map(|i| ContactPlanWindowEntry {
            window_id: (i + 1) as u32,
            start_epoch_s: 1770000000 + (i as u64) * 7200,
            duration_s: 3600,
            link_data_rate_kbps: 100_000,
            optical_channel_id: (i as u16) + 1,
        })
        .collect()
}

fn sample_chunk_receipts(count: usize) -> Vec<BundleChunkReceipt> {
    (0..count)
        .map(|i| BundleChunkReceipt {
            chunk_index: i as u32,
            chunk_hash: [(i as u8).wrapping_add(0x33); 32],
            custody_signature: [(i as u8).wrapping_add(0x44); 64],
        })
        .collect()
}

#[test]
fn integration_stage120_deep_space_dtn_lifecycle() {
    let ground = HgeiV3([0x10; 32]);
    let craft = HgeiV3([0x20; 32]);
    let initial_root = [0x55; 32];

    let mut engine = DeepSpaceDtnEngine::new(ground, craft, initial_root).unwrap();

    // Step 1: Predict contact opportunities
    let windows = sample_contact_windows(5);
    let contact_root = engine
        .execute_step1_predict_contact_windows(BASELINE_EARTH_MARS, &windows)
        .expect("Step 1 predict contact windows must succeed");

    // Step 2: Bundle custody transfer
    let chunks = sample_chunk_receipts(8);
    let bundle_id = [0x77; 32];
    let custody_digest = engine
        .execute_step2_bundle_custody_transfer(&bundle_id, &chunks)
        .expect("Step 2 bundle custody transfer must succeed");

    // Step 3: Latch deep space epoch 1
    let desc1 = engine
        .execute_step3_latch_deep_space_state(
            1,
            BASELINE_EARTH_MARS,
            8,
            850,    // 850 seconds light-time delay
            25_000, // +25 ppm Doppler shift
            contact_root,
            custody_digest,
        )
        .expect("Step 3 latch state must succeed");

    assert_eq!(desc1.magic, DEEP_SPACE_DTN_MAGIC);
    assert_eq!(desc1.planetary_baseline, BASELINE_EARTH_MARS);
    assert_eq!(desc1.dsn_epoch, 1);
    assert_eq!(desc1.bundle_chunk_count, 8);
    assert_eq!(desc1.one_way_light_time_seconds, 850);
    assert_eq!(desc1.relativistic_doppler_drift_ppb, 25_000);
    assert!(desc1.execution_latency_ns <= MAX_DEEP_SPACE_DTN_LATENCY_NS);
    assert!(desc1.verify_mac().is_ok());

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), DEEP_SPACE_DTN_WIRE_LEN);
    let decoded1 = DeepSpaceDtnDescriptor::from_wire_bytes(&wire1)
        .expect("Canonical wire decode must succeed");
    assert_eq!(desc1, decoded1);

    // Continuous progression: epoch 2
    let desc2 = engine
        .execute_step3_latch_deep_space_state(
            2,
            BASELINE_EARTH_MARS,
            8,
            852,
            25_050,
            contact_root,
            custody_digest,
        )
        .expect("Epoch 2 latch must succeed");
    assert_eq!(desc2.dsn_epoch, 2);
    assert_ne!(desc1.post_transit_state_root, desc2.post_transit_state_root);
    assert!(desc2.verify_mac().is_ok());
}

#[test]
fn integration_stage120_deep_space_dtn_16_point_tamper_matrix() {
    let ground = HgeiV3([0x31; 32]);
    let craft = HgeiV3([0x32; 32]);
    let mut engine = DeepSpaceDtnEngine::new(ground, craft, [0x01; 32]).unwrap();

    let windows = sample_contact_windows(4);
    let contact_root = engine
        .execute_step1_predict_contact_windows(BASELINE_EARTH_MOON, &windows)
        .unwrap();
    let chunks = sample_chunk_receipts(6);
    let bundle_id = [0x99; 32];
    let custody_digest = engine
        .execute_step2_bundle_custody_transfer(&bundle_id, &chunks)
        .unwrap();

    let desc = engine
        .execute_step3_latch_deep_space_state(
            1,
            BASELINE_EARTH_MOON,
            6,
            2,
            120,
            contact_root,
            custody_digest,
        )
        .unwrap();
    let valid_wire = desc.to_wire_bytes();

    let tamper_offsets = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        6,   // planetary_baseline
        8,   // dsn_epoch
        12,  // bundle_chunk_count
        16,  // one_way_light_time_seconds
        20,  // relativistic_doppler_drift_ppb
        28,  // execution_latency_ns
        36,  // ground_station HGEI
        68,  // spacecraft HGEI
        100, // contact_schedule_merkle_root
        132, // custody_receipt_digest
        164, // post_transit_state_root
        196, // reserved byte
        208, // MAC byte 0
        239, // MAC byte 31
    ];

    for &offset in &tamper_offsets {
        let mut tampered = valid_wire;
        tampered[offset] ^= 0x5A;
        let res = DeepSpaceDtnDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage120_deep_space_dtn_latency_slo_and_regression_enforcement() {
    let ground = HgeiV3([0x41; 32]);
    let craft = HgeiV3([0x42; 32]);
    let mut engine = DeepSpaceDtnEngine::new(ground, craft, [0xAA; 32]).unwrap();

    let windows = sample_contact_windows(3);
    let contact_root = engine
        .execute_step1_predict_contact_windows(BASELINE_EARTH_MARS, &windows)
        .unwrap();
    let chunks = sample_chunk_receipts(4);
    let bundle_id = [0x55; 32];
    let custody_digest = engine
        .execute_step2_bundle_custody_transfer(&bundle_id, &chunks)
        .unwrap();

    // Valid epoch 5 latch
    let desc = engine
        .execute_step3_latch_deep_space_state(
            5,
            BASELINE_EARTH_MARS,
            4,
            600,
            15_000,
            contact_root,
            custody_digest,
        )
        .unwrap();
    assert!(desc.execution_latency_ns <= MAX_DEEP_SPACE_DTN_LATENCY_NS);

    // Reject equal epoch regression
    let err_equal = engine.execute_step3_latch_deep_space_state(
        5,
        BASELINE_EARTH_MARS,
        4,
        600,
        15_000,
        contact_root,
        custody_digest,
    );
    assert!(matches!(
        err_equal,
        Err(DeepSpaceDtnError::InvalidEpochProgression { .. })
    ));

    // Reject earlier epoch regression
    let err_earlier = engine.execute_step3_latch_deep_space_state(
        4,
        BASELINE_EARTH_MARS,
        4,
        600,
        15_000,
        contact_root,
        custody_digest,
    );
    assert!(matches!(
        err_earlier,
        Err(DeepSpaceDtnError::InvalidEpochProgression { .. })
    ));

    // Reject excessive Doppler drift (> 500_000 ppb)
    let err_doppler = engine.execute_step3_latch_deep_space_state(
        6,
        BASELINE_EARTH_MARS,
        4,
        600,
        550_000, // 550 ppm > 500 ppm max
        contact_root,
        custody_digest,
    );
    assert!(matches!(
        err_doppler,
        Err(DeepSpaceDtnError::ExcessiveDopplerDrift { .. })
    ));
}
