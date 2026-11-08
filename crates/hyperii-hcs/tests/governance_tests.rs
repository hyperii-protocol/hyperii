#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hcs` Stage 59 Resource Governance, Multi-Tenant Quotas & Verifiable Metering Engine (`ADR-345`)

use hyperii_crypto::HgeiV3;
use hyperii_hcs::governance::{
    GovernanceEngine, GovernanceError, ResourceQuotaPolicy, UsageMeteringReceipt, METERING_MAGIC,
    WIRE_LEN,
};

#[test]
fn integration_stage59_multi_tenant_quota_and_token_bucket_enforcement() {
    let auth_key = [0x59u8; 32];
    let mut engine = GovernanceEngine::new(auth_key);

    let executor = HgeiV3::from_inception_bytes(b"hyperii:service:ai_inference");
    let micro_tenant = HgeiV3::from_inception_bytes(b"hyperii:tenant:iot_sensor");
    let standard_tenant = HgeiV3::from_inception_bytes(b"hyperii:tenant:web_app");

    // 1. Register micro tenant (10 req/s, 256 compute tokens max, 50,000 credits)
    let micro_policy = ResourceQuotaPolicy::default_micro();
    engine.register_tenant(micro_tenant, micro_policy, 1_000_000);

    // 2. Register standard tenant (100 req/s, 4096 compute tokens max, 1,000,000 credits)
    let standard_policy = ResourceQuotaPolicy::default_standard();
    engine.register_tenant(standard_tenant, standard_policy, 1_000_000);

    // 3. Micro Tenant: Compute token exceeding 256 must be rejected
    let compute_err = engine
        .record_usage(executor, micro_tenant, 1, 100, 512, 10, 1_000_000)
        .expect_err("512 tokens must exceed 256 token limit for micro tenant");
    assert_eq!(
        compute_err,
        GovernanceError::ComputeTokenLimitExceeded {
            requested_tokens: 512,
            max_allowed: 256,
        }
    );

    // 4. Micro Tenant: Valid call succeeds within limits
    let receipt1 = engine
        .record_usage(executor, micro_tenant, 1, 100, 128, 5, 1_000_000)
        .expect("micro call within quota must succeed");
    assert_eq!(receipt1.micro_credits_debited, 5);
    assert_eq!(receipt1.cumulative_account_balance, 49_995);

    // 5. Standard Tenant: Can run 2048 compute tokens
    let receipt2 = engine
        .record_usage(executor, standard_tenant, 1, 1024, 2048, 100, 1_000_000)
        .expect("standard call within quota must succeed");
    assert_eq!(receipt2.micro_credits_debited, 100);
    assert_eq!(receipt2.cumulative_account_balance, 999_900);

    // 6. Rate Limit Exhaustion Test on Micro Tenant
    // Micro capacity = 10 * 110% = 11 tokens.
    // Incur remaining 10 calls rapidly at the same timestamp (t = 1_000_000 us)
    for _ in 0..10 {
        engine
            .record_usage(executor, micro_tenant, 1, 10, 50, 1, 1_000_000)
            .expect("burst calls within capacity must succeed");
    }

    // Next call at same timestamp must be blocked by rate limit
    let rate_err = engine
        .record_usage(executor, micro_tenant, 1, 10, 50, 1, 1_000_000)
        .expect_err("burst over-capacity must be rate limited");
    assert!(matches!(
        rate_err,
        GovernanceError::RateLimitExceeded { .. }
    ));

    // 7. Time Replenishment: Advance timestamp by 500 ms (500_000 us) -> refills 5 tokens
    let replenished_res = engine.record_usage(executor, micro_tenant, 1, 10, 50, 1, 1_500_000);
    assert!(
        replenished_res.is_ok(),
        "Token replenishment over elapsed time must allow new calls"
    );
}

#[test]
fn integration_stage59_credit_accounting_and_metering_receipt_emission() {
    let auth_key = [0x60u8; 32];
    let mut engine = GovernanceEngine::new(auth_key);

    let executor = HgeiV3::from_inception_bytes(b"hyperii:service:llm_gateway");
    let payer = HgeiV3::from_inception_bytes(b"hyperii:tenant:fintech_corp");

    let policy = ResourceQuotaPolicy {
        max_requests_per_sec: 1000,
        max_bandwidth_bytes_per_sec: 100 * 1024 * 1024,
        max_compute_tokens_per_call: 8192,
        burst_allowance_pct: 120,
        initial_credit_balance: 500, // starting balance 500 micro-credits
    };

    engine.register_tenant(payer, policy, 10_000_000);

    // 1. Debit 300 credits
    let r1 = engine
        .record_usage(executor, payer, 1, 2048, 1000, 300, 10_000_000)
        .expect("debit 300 credits succeeds");
    assert_eq!(r1.cumulative_account_balance, 200);
    assert!(engine.verify_receipt(&r1).is_ok());

    // 2. Attempt to debit 250 credits (exceeds balance of 200) -> InsufficientCredits error
    let credit_err = engine
        .record_usage(executor, payer, 1, 2048, 1000, 250, 10_001_000)
        .expect_err("balance exhaustion must reject");
    assert_eq!(
        credit_err,
        GovernanceError::InsufficientCredits {
            required: 250,
            current_balance: 200,
        }
    );

    // 3. Top-up account by 5,000 credits
    engine
        .accounts
        .get_mut(&payer.0)
        .unwrap()
        .top_up_credits(5000);
    assert_eq!(engine.accounts.get(&payer.0).unwrap().credit_balance, 5200);

    // 4. Retry debit of 250 credits -> now succeeds!
    let r2 = engine
        .record_usage(executor, payer, 1, 2048, 1000, 250, 10_002_000)
        .expect("debit after top-up succeeds");
    assert_eq!(r2.cumulative_account_balance, 4950);
    assert!(engine.verify_receipt(&r2).is_ok());

    // 5. Total account aggregation metrics
    let acct = engine.accounts.get(&payer.0).unwrap();
    assert_eq!(acct.total_requests_served, 2);
    assert_eq!(acct.total_tokens_consumed, 2000);
    assert_eq!(acct.total_credits_debited, 550);
}

#[test]
fn integration_stage59_metering_receipt_wire_codec_and_tamper_matrix() {
    let auth_key = [0x77u8; 32];
    let executor = HgeiV3::from_inception_bytes(b"hyperii:executor:service:auth");
    let payer = HgeiV3::from_inception_bytes(b"hyperii:payer:client:verified");
    let receipt_id = [0xAAu8; 32];

    let receipt = UsageMeteringReceipt::new_signed(
        receipt_id,
        executor,
        payer,
        1_700_500_600_000,
        5,
        1024,
        250,
        9750,
        [0u8; 20],
        &auth_key,
    );

    // 1. Verify exact wire length
    let wire = receipt.to_wire_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &METERING_MAGIC);

    // 2. Decode and verify all fields
    let decoded =
        UsageMeteringReceipt::from_wire_bytes(&wire).expect("wire descriptor decodes cleanly");
    assert_eq!(decoded.receipt_id, receipt_id);
    assert_eq!(decoded.executor_hgei, executor);
    assert_eq!(decoded.payer_hgei, payer);
    assert_eq!(decoded.metering_hlc, 1_700_500_600_000);
    assert_eq!(decoded.req_units_consumed, 5);
    assert_eq!(decoded.compute_tokens_consumed, 1024);
    assert_eq!(decoded.micro_credits_debited, 250);
    assert_eq!(decoded.cumulative_account_balance, 9750);
    assert_eq!(decoded.auth_mac, receipt.auth_mac);
    assert!(decoded.verify_mac(&auth_key));

    // 3. Length corruption rejects
    assert_eq!(
        UsageMeteringReceipt::from_wire_bytes(&wire[..191]),
        Err(GovernanceError::InvalidWireLength {
            expected: 192,
            received: 191
        })
    );

    // 4. Magic corruption rejects
    let mut bad_magic = wire;
    bad_magic[0] ^= 0x01;
    assert_eq!(
        UsageMeteringReceipt::from_wire_bytes(&bad_magic),
        Err(GovernanceError::InvalidMagic)
    );

    // 5. Wrong auth key fails MAC
    let wrong_key = [0x33u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // 6. Comprehensive Bit-Tampering Sweep: Every byte flipped across [4..192] must fail MAC verification
    for offset in 4..WIRE_LEN {
        let mut tampered = wire;
        tampered[offset] ^= 0x80;
        let tampered_decoded = UsageMeteringReceipt::from_wire_bytes(&tampered)
            .expect("tampered wire parses structural layout");
        assert!(
            !tampered_decoded.verify_mac(&auth_key),
            "Tampering at byte offset {} must fail MAC verification",
            offset
        );
    }
}
