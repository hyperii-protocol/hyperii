#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hnx` Transport Framing, CPCP, FLIP & HCache (`ADR-309..321`)

use hyperii_crypto::{DomainContext, HgeiV3};
use hyperii_hnx::{
    compute_decorrelated_jitter_ms, ClassCreditPools, DualClockEnvelope, FlipDecision,
    FlipGatekeeper, HCacheManifest, HnxShortHeaderV3, TrafficClass,
};

#[test]
fn integration_per_path_pn_and_cpcp_credit_isolation() {
    let hdr = HnxShortHeaderV3 {
        key_phase: true,
        spin_bit: false,
        pn_byte_len: 2,
        traffic_class: TrafficClass::P0Control,
        path_id: 9,
        key_epoch_lo: 42,
        dcid: 0x1122334455667788,
        truncated_pn: 0x1234,
    };
    let mut wire = [0u8; 16];
    hdr.encode(&mut wire);
    let dec = HnxShortHeaderV3::decode(&wire).unwrap();
    assert_eq!(dec, hdr);
    assert_eq!(dec.reconstruct_full_pn(0x0001_1200), 0x0001_1234);

    let mut pools = ClassCreditPools::new_standard();
    assert!(pools.try_acquire(TrafficClass::P0Control, 1024));
    pools.release(TrafficClass::P0Control, 1024);
}

#[test]
fn integration_flip_hcache_and_reconnect_jitter() {
    let mut flip = FlipGatekeeper::new();
    let key = 0x9988_7766u128;
    let params = [0xAAu8; 32];
    assert_eq!(
        flip.check_and_fence(key, params, 10),
        FlipDecision::ExecuteFirstTime { fencing_token: 10 }
    );
    flip.complete_execution(key, 10, [0xEE; 32]).unwrap();
    assert_eq!(
        flip.check_and_fence(key, params, 10),
        FlipDecision::ReplayCachedResult([0xEE; 32])
    );

    let origin_sk = [0x77u8; 32];
    let origin_pk = DomainContext::HcacheBlindManifest.derive_public_key(&origin_sk);
    let payload = vec![0x5A; 2048];
    let manifest = HCacheManifest::sign_origin(
        HgeiV3([0x11; 32]),
        &origin_sk,
        1,
        [0x22; 32],
        &payload,
        2_000,
    );
    assert!(manifest.verify(&origin_pk, &payload, 1_000));

    let mut env = DualClockEnvelope::new(200_000, 1_000_000);
    env.deduct_local_dwell_us(50_000, 10_000).unwrap();
    assert_eq!(env.remaining_budget_us, 140_000);

    let jitter = compute_decorrelated_jitter_ms(100, 190, 12345);
    assert!(jitter >= 25 && jitter <= 30_000);
}
