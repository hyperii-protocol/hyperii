#![forbid(unsafe_code)]
//! # Stage 69 Integration Tests — Zero-Trust Blind Edge Caching ('HCache') & Multicast Delta Aggregation (ADR-012, ADR-321)

use hyperii_crypto::{blake3_hash, HgeiV3};
use hyperii_hnx::hcache::{
    HCacheEngine, HCacheError, HCacheSlice, HCacheSliceDescriptor, MulticastDeltaAggregator,
    FLAG_BAO_PROVEN, FLAG_BLIND_ENCRYPTED, FLAG_MULTICAST_COALESCED, FLAG_ORIGIN_AUTHORITATIVE,
    HCACHE_SLICE_MAGIC, WIRE_LEN,
};

fn create_bao_proven_slice(index: u16, total: u16, ciphertext: &[u8]) -> HCacheSlice {
    let chunk_hash = blake3_hash(ciphertext);
    let left_sibling = [0x33u8; 32];
    let right_sibling = [0x44u8; 32];

    let mut level1 = Vec::new();
    level1.extend_from_slice(&chunk_hash);
    level1.extend_from_slice(&left_sibling);
    let n1 = blake3_hash(&level1);

    let mut level2 = Vec::new();
    level2.extend_from_slice(&n1);
    level2.extend_from_slice(&right_sibling);
    let root = blake3_hash(&level2);

    let mut merkle_branch = [0u8; 64];
    merkle_branch[0..32].copy_from_slice(&left_sibling);
    merkle_branch[32..64].copy_from_slice(&right_sibling);

    HCacheSlice {
        slice_index: index,
        total_slices: total,
        ciphertext: ciphertext.to_vec(),
        merkle_branch,
        root_hash: root,
    }
}

#[test]
fn integration_stage69_blind_cache_slice_put_get_and_expiration() {
    let mut engine = HCacheEngine::new(64);
    let principal = HgeiV3([0x31; 32]);
    let content_hash = [0x55; 32];
    let cache_key = HCacheEngine::derive_cache_key(&principal, "model-weights-v3", &content_hash);

    let s0 = create_bao_proven_slice(0, 3, b"chunk_payload_zero_encrypted");
    let s1 = create_bao_proven_slice(1, 3, b"chunk_payload_one_encrypted");
    let s2 = create_bao_proven_slice(2, 3, b"chunk_payload_two_encrypted");

    let ttl_ns = 1_800_000_000_000;

    engine
        .put_slice(cache_key, s0.clone(), ttl_ns)
        .expect("put slice 0");
    engine
        .put_slice(cache_key, s1.clone(), ttl_ns)
        .expect("put slice 1");
    engine
        .put_slice(cache_key, s2.clone(), ttl_ns)
        .expect("put slice 2");

    // Fetch before expiration
    let now_valid = 1_750_000_000_000;
    let r0 = engine.get_slice(&cache_key, 0, now_valid).expect("get s0");
    let r1 = engine.get_slice(&cache_key, 1, now_valid).expect("get s1");
    let r2 = engine.get_slice(&cache_key, 2, now_valid).expect("get s2");

    assert_eq!(r0.ciphertext, s0.ciphertext);
    assert_eq!(r1.ciphertext, s1.ciphertext);
    assert_eq!(r2.ciphertext, s2.ciphertext);
    assert_eq!(engine.cache_hits(), 3);

    // Fetch after expiration
    let now_expired = 1_850_000_000_000;
    let exp_res = engine.get_slice(&cache_key, 0, now_expired);
    assert!(matches!(
        exp_res,
        Err(HCacheError::CacheEntryExpired { .. })
    ));
    assert_eq!(engine.cache_misses(), 1);
}

#[test]
fn integration_stage69_multicast_delta_aggregation_and_coalescing() {
    let mut aggregator = MulticastDeltaAggregator::new();
    let cache_key = [0x77u8; 32];
    let slice_idx = 4u16;

    // Simulate 10 nodes requesting the exact same delta slice in parallel
    let mut primary_count = 0;
    let mut coalesced_count = 0;

    for i in 0..10 {
        let is_primary = aggregator.request_slice(cache_key, slice_idx);
        if is_primary {
            primary_count += 1;
        } else {
            coalesced_count += 1;
        }
        assert_eq!(aggregator.total_requests(), i + 1);
    }

    assert_eq!(primary_count, 1);
    assert_eq!(coalesced_count, 9);
    assert_eq!(aggregator.coalesced_savings(), 9);

    // Single upstream completion dispatches to all 10 subscribers
    let listeners_notified = aggregator.complete_slice(&cache_key, slice_idx);
    assert_eq!(listeners_notified, 10);

    // Subsequent request is treated as a new primary fetch
    let next_is_primary = aggregator.request_slice(cache_key, slice_idx);
    assert!(next_is_primary);
}

#[test]
fn integration_stage69_hcache_descriptor_wire_codec_and_tamper_matrix() {
    let auth_key = [0x42u8; 32];
    let origin = HgeiV3([0x89; 32]);
    let key_hash = [0x99; 32];
    let root_hash = [0xAB; 32];
    let branch_digest = [0xCD; 32];

    let desc = HCacheSliceDescriptor::new_signed(
        FLAG_BLIND_ENCRYPTED
            | FLAG_BAO_PROVEN
            | FLAG_MULTICAST_COALESCED
            | FLAG_ORIGIN_AUTHORITATIVE,
        3,
        16,
        4096,
        1_750_000_000_000,
        key_hash,
        origin,
        root_hash,
        branch_digest,
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &HCACHE_SLICE_MAGIC);

    let decoded = HCacheSliceDescriptor::from_bytes(&wire, &auth_key).expect("decode valid wire");
    assert_eq!(decoded.slice_index, 3);
    assert_eq!(decoded.total_slices, 16);
    assert_eq!(decoded.chunk_len, 4096);
    assert_eq!(decoded.origin_hgei, origin);
    assert_eq!(decoded.content_merkle_root, root_hash);

    // Tamper sweep across 16 critical byte offsets
    for offset in [
        0, 4, 5, 6, 8, 10, 14, 16, 24, 56, 88, 120, 152, 175, 176, 207,
    ] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            HCacheSliceDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must fail MAC verification"
        );
    }
}
