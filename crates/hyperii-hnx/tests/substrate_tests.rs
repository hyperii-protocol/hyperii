#![forbid(unsafe_code)]
//! Integration Test Suite: Stage 68 High-Throughput Substrates & Thundering Herd Suppression (ADR-001, ADR-321)

use hyperii_crypto::HgeiV3;
use hyperii_hnx::substrate::{
    AdmissionDecision, ShmRingBufferEngine, SubstrateBindingDescriptor,
    ThunderingHerdSuppressionManager, FLAG_HERD_SUPPRESSION_ACTIVE, FLAG_SHM_ZERO_COPY,
    SUBSTRATE_BINDING_MAGIC, SUBSTRATE_IPC_SHM, WIRE_LEN,
};

#[test]
fn integration_stage68_shm_ring_buffer_zero_copy_dispatch() {
    let mut shm = ShmRingBufferEngine::new(64);

    // Enqueue 50 frames
    for i in 0..50 {
        let frame_payload = format!("SHM_FRAME_PAYLOAD_TOKEN_{i}").into_bytes();
        let slot = shm.enqueue_frame(frame_payload).expect("enqueue frame");
        assert_eq!(slot, i);
    }

    assert_eq!(shm.total_enqueued(), 50);
    assert_eq!(shm.head_offset(), 50);

    let merkle_root = shm.compute_ring_merkle_root();
    assert_ne!(merkle_root, [0u8; 32]);

    // Dequeue all 50 frames and verify FIFO order
    for i in 0..50 {
        let expected_payload = format!("SHM_FRAME_PAYLOAD_TOKEN_{i}").into_bytes();
        let frame = shm.dequeue_frame().expect("dequeue frame");
        assert_eq!(frame, expected_payload);
    }

    assert_eq!(shm.dequeue_frame(), None);
}

#[test]
fn integration_stage68_thundering_herd_decorrelated_jitter_and_wfq() {
    let mut mgr = ThunderingHerdSuppressionManager::new();

    // 1. Verify decorrelated jitter across 20 distinct peer HGEIs
    let mut backoffs = Vec::new();
    for i in 0..20 {
        let peer = HgeiV3([i as u8; 32]);
        let b = mgr.compute_reconnect_backoff(2, &peer, 10_000);
        backoffs.push(b);
    }

    // Jitter must be well-distributed (not all equal)
    let first = backoffs[0];
    let has_variation = backoffs.iter().any(|&b| b != first);
    assert!(has_variation, "Jitter must decorrelate distinct nodes");

    // 2. Verify 8:1 WFQ Admission Ratio
    let mut resumption_admissions = 0;
    let mut cold_admissions = 0;

    for _ in 0..18 {
        match mgr.schedule_next_admission(true, true) {
            AdmissionDecision::AdmitSessionResumption => resumption_admissions += 1,
            AdmissionDecision::AdmitColdHandshake => cold_admissions += 1,
            AdmissionDecision::RejectShed => {}
        }
    }

    assert_eq!(resumption_admissions, 16); // 8 * 2
    assert_eq!(cold_admissions, 2); // 1 * 2
}

#[test]
fn integration_stage68_substrate_descriptor_wire_codec_and_tamper_rejection() {
    let auth_key = [0x33u8; 32];
    let peer = HgeiV3([0x44; 32]);

    let desc = SubstrateBindingDescriptor::new_signed(
        SUBSTRATE_IPC_SHM,
        FLAG_SHM_ZERO_COPY | FLAG_HERD_SUPPRESSION_ACTIVE,
        5000,
        2_097_152, // 2 MiB shm
        512,
        256,
        15_000, // 1.5x load factor
        800,
        peer,
        [0x77; 16],
        [0x88; 32],
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &SUBSTRATE_BINDING_MAGIC);

    let decoded = SubstrateBindingDescriptor::from_bytes(&wire, &auth_key)
        .expect("Decoded wire matches descriptor");
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.substrate_code, SUBSTRATE_IPC_SHM);
    assert_eq!(
        decoded.flags,
        FLAG_SHM_ZERO_COPY | FLAG_HERD_SUPPRESSION_ACTIVE
    );
    assert_eq!(decoded.epoch_id, 5000);
    assert_eq!(decoded.shm_capacity_bytes, 2_097_152);
    assert_eq!(decoded.server_load_factor, 15_000);
    assert_eq!(decoded.retry_backoff_ms, 800);
    assert_eq!(decoded.peer_hgei, peer);

    // Tamper rejection sweep across 16 offsets
    for offset in [
        0, 4, 5, 6, 8, 16, 24, 32, 40, 44, 48, 80, 96, 128, 191, 192, 223,
    ] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            SubstrateBindingDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tampering at offset {offset} must fail verification"
        );
    }
}
