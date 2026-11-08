#![forbid(unsafe_code)]
//! Integration Test Suite: Stage 76 Content-Addressed Blind Edge Caching & Delta-CRDT State Sync (Walkthrough 4)
//!
//! Master Specification §13.3, §7.4, §10.2, Features F7/F8/F9/F10, `CONF-058`.

use hyperii_crypto::HgeiV3;
use hyperii_hnx::blind_sync_walkthrough::*;

#[test]
fn integration_stage76_complete_blind_sync_walkthrough_execution() {
    let mac_key = [0x88u8; 32];
    let mut engine = BlindSyncWalkthroughEngine::new();
    let epoch_ns = 1_725_000_000_000_000_000;

    let descriptor = engine
        .run_complete_walkthrough(&mac_key, epoch_ns)
        .expect("Walkthrough 4 execution should succeed");

    // 1. Verify Header & Flag Invariants
    assert_eq!(descriptor.version, 1);
    assert_eq!(descriptor.slices_streamed, 2);
    assert_eq!(descriptor.converged_crdt_entries, 2);
    assert_eq!(descriptor.partition_recovery_epoch, epoch_ns);
    assert!(descriptor.reconnect_delay_ms >= 100 && descriptor.reconnect_delay_ms <= 2000);

    let expected_flags = FLAG_CACHE_SLICE_VERIFIED
        | FLAG_HERD_JITTER_ENFORCED
        | FLAG_CRDT_JOIN_CONVERGED
        | FLAG_MULTICAST_COALESCED;
    assert_eq!(descriptor.stage_flags, expected_flags);

    // 2. Verify Cryptographic Integrity
    assert!(descriptor.verify_mac(&mac_key));

    // 3. Verify Canonical Wire Encoding
    let wire = descriptor.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &BLIND_SYNC_MAGIC);

    // 4. Verify Canonical Wire Decoding
    let decoded = BlindSyncLifecycleDescriptor::decode(&wire).expect("wire decode must succeed");
    assert_eq!(decoded, descriptor);
    assert!(decoded.verify_mac(&mac_key));
}

#[test]
fn integration_stage76_blind_cache_bao_proof_and_jitter_distribution() {
    let mut engine = BlindSyncWalkthroughEngine::new();

    // 1. Jitter distribution sweep across 100 simulated reconnecting nodes
    let min_ms = 100u16;
    let max_ms = 2000u16;
    let mut observed_jitters = Vec::with_capacity(100);

    for i in 0..100u8 {
        let node_hgei = HgeiV3([i; 32]);
        let delay = engine
            .compute_reconnect_jitter(&node_hgei, 1, min_ms, max_ms)
            .expect("jitter computation must succeed");
        assert!(delay >= min_ms && delay <= max_ms);
        observed_jitters.push(delay);
    }

    // Verify statistical dispersion: min and max in sample differ significantly
    let min_obs = *observed_jitters.iter().min().unwrap();
    let max_obs = *observed_jitters.iter().max().unwrap();
    assert!(
        max_obs - min_obs > 500,
        "Jitters must show broad dispersion across window"
    );

    // 2. Multicast Request Coalescing
    let blind_key = [0x55u8; 32];
    let chunk = BlindEncryptedChunk {
        slice_index: 0,
        total_slices: 1,
        ciphertext: vec![1, 2, 3],
        bao_sibling_hash: [0u8; 32],
    };
    // Cache entry required before query
    let mut parent = [0u8; 64];
    parent[0..32].copy_from_slice(&hyperii_crypto::blake3_hash(&chunk.ciphertext));
    let root = hyperii_crypto::blake3_hash(&parent);
    engine
        .store_and_verify_blind_slices(blind_key, vec![chunk], &root)
        .expect("store succeeds");

    let first = engine.query_coalesced_cache(&blind_key).unwrap();
    assert!(!first, "first request should initiate upstream fetch");
    let second = engine.query_coalesced_cache(&blind_key).unwrap();
    assert!(second, "subsequent request must be coalesced");
}

#[test]
fn integration_stage76_descriptor_wire_codec_and_16_point_tamper_matrix() {
    let mac_key = [0x66u8; 32];
    let mut engine = BlindSyncWalkthroughEngine::new();
    let desc = engine
        .run_complete_walkthrough(&mac_key, 3_000_000_000)
        .expect("walkthrough should succeed");

    let wire = desc.encode();
    assert_eq!(wire.len(), 224);

    // 16 distinct tamper offsets across the 224-byte descriptor
    let tamper_offsets = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        3,   // Magic byte 3
        4,   // Version
        5,   // Stage Flags
        6,   // Reconnect delay byte 0
        8,   // CRDT entries byte 0
        10,  // Slices streamed byte 0
        16,  // Recovery epoch byte 0
        24,  // Origin HGEI byte 0
        56,  // Relay HGEI byte 0
        88,  // Blind cache key byte 0
        120, // Bao slice root byte 0
        152, // Converged state digest byte 0
        184, // Reserved byte 0
        192, // MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x7F;

        let res = BlindSyncLifecycleDescriptor::decode(&tampered);
        if let Ok(tampered_desc) = res {
            assert!(
                !tampered_desc.verify_mac(&mac_key),
                "Tampered descriptor at offset {offset} must fail MAC verification"
            );
        }
    }
}
