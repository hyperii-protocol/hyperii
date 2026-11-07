//! HyperII v3.0 Stage 45 Integration Tests: Streaming Sub-Cent Micro-Payment Channels & HTLCs (`ADR-331`)

#![forbid(unsafe_code)]

use hyperii_crypto::{blake3_derive_key, HgeiV3};
use hyperii_hcs::micropayment::{
    ChannelStatus, MicroPaymentChannel, PaymentError, PaymentVoucher, DOMAIN_HTLC_CONTRACT,
};
use std::time::Instant;

#[test]
fn integration_stage45_subcent_payment_streaming_throughput() {
    let channel_id = [0x45u8; 32];
    let payer = HgeiV3([0x10u8; 32]);
    let payee = HgeiV3([0x20u8; 32]);
    let payer_seed = [0xAAu8; 32];

    // Deposit 10,000,000 nano-credits ($0.10)
    let total_deposit = 10_000_000u64;
    let mut channel = MicroPaymentChannel::open(channel_id, payer, payee, total_deposit, 100);

    let t0 = Instant::now();
    let stream_count = 1000usize;
    let delta_per_voucher = 50u64; // Sub-cent unit (0.0005 cents)

    for i in 1..=stream_count {
        let cumulative = (i as u64) * delta_per_voucher;
        let voucher = channel
            .create_voucher(cumulative, &payer_seed)
            .expect("voucher generation succeeds");

        // Verify wire encoding roundtrip
        let wire = voucher.to_wire_bytes();
        assert_eq!(wire.len(), PaymentVoucher::WIRE_LEN);
        let parsed_voucher = PaymentVoucher::from_wire_bytes(&wire).expect("wire parsing succeeds");

        let applied_delta = channel
            .apply_voucher(&parsed_voucher, &payer_seed)
            .expect("voucher application succeeds");

        assert_eq!(applied_delta, delta_per_voucher);
        assert_eq!(channel.settled_amount, cumulative);
        assert_eq!(channel.current_sequence, i as u64);
    }

    let elapsed = t0.elapsed();
    let total_settled = (stream_count as u64) * delta_per_voucher;
    assert_eq!(channel.settled_amount, total_settled);
    assert_eq!(channel.available_capacity(), total_deposit - total_settled);

    println!(
        "Streamed {} micro-vouchers in {:.2} ms ({:.0} vouchers/sec)",
        stream_count,
        elapsed.as_secs_f64() * 1000.0,
        (stream_count as f64) / elapsed.as_secs_f64()
    );

    // Final cooperative settlement
    let (payer_final, payee_final) = channel.close_cooperative().expect("close succeeds");
    assert_eq!(payee_final, total_settled);
    assert_eq!(payer_final, total_deposit - total_settled);
    assert_eq!(channel.status, ChannelStatus::Settled);
}

#[test]
fn integration_stage45_voucher_replay_overdraw_and_tamper_defenses() {
    let channel_id = [0x50u8; 32];
    let payer = HgeiV3([0x11u8; 32]);
    let payee = HgeiV3([0x22u8; 32]);
    let payer_seed = [0xBBu8; 32];

    let mut channel = MicroPaymentChannel::open(channel_id, payer, payee, 100_000, 1);

    // Step 1: Valid voucher 1
    let v1 = channel.create_voucher(10_000, &payer_seed).unwrap();
    assert_eq!(channel.apply_voucher(&v1, &payer_seed), Ok(10_000));

    // Step 2: Replay attack with same sequence voucher
    let replay_err = channel.apply_voucher(&v1, &payer_seed);
    assert_eq!(
        replay_err,
        Err(PaymentError::InvalidSequence {
            expected_min: 2,
            received: 1
        })
    );

    // Step 3: Valid voucher 2
    let v2 = channel.create_voucher(25_000, &payer_seed).unwrap();
    assert_eq!(channel.apply_voucher(&v2, &payer_seed), Ok(15_000));

    // Step 4: Replay with stale voucher 1 again
    assert_eq!(
        channel.apply_voucher(&v1, &payer_seed),
        Err(PaymentError::InvalidSequence {
            expected_min: 3,
            received: 1
        })
    );

    // Step 5: Overdraw defense (trying to spend 150_000 > 100_000 total deposit)
    let overdraw_err = channel.create_voucher(150_000, &payer_seed);
    assert_eq!(
        overdraw_err,
        Err(PaymentError::InsufficientDeposit {
            requested: 150_000,
            available: 100_000
        })
    );

    // Step 6: Monotonicity violation (trying to reduce cumulative balance from 25_000 to 20_000)
    let non_monotonic = PaymentVoucher::new_signed(
        channel_id,
        3,
        20_000, // < 25_000
        payer,
        payee,
        &payer_seed,
    );
    assert_eq!(
        channel.apply_voucher(&non_monotonic, &payer_seed),
        Err(PaymentError::MonotonicityViolation {
            current: 25_000,
            requested: 20_000
        })
    );

    // Step 7: Signature tampering defense
    let mut tampered_v3 = channel.create_voucher(30_000, &payer_seed).unwrap();
    tampered_v3.signature[0] ^= 0xFF; // Flip signature bit
    assert_eq!(
        channel.apply_voucher(&tampered_v3, &payer_seed),
        Err(PaymentError::InvalidSignature)
    );
}

#[test]
fn integration_stage45_htlc_atomic_execution_and_timeout_refund() {
    let channel_id = [0x60u8; 32];
    let payer = HgeiV3([0x33u8; 32]);
    let payee = HgeiV3([0x44u8; 32]);

    let mut channel = MicroPaymentChannel::open(channel_id, payer, payee, 500_000, 10);

    let htlc1_id = [0x01u8; 32];
    let preimage1 = [0x77u8; 32];
    let hash_lock1 = blake3_derive_key(DOMAIN_HTLC_CONTRACT, &preimage1);

    let htlc2_id = [0x02u8; 32];
    let preimage2 = [0x88u8; 32];
    let hash_lock2 = blake3_derive_key(DOMAIN_HTLC_CONTRACT, &preimage2);

    // Lock HTLC 1 (150,000 nano-credits, expires at HLC 1000)
    let _h1 = channel
        .lock_htlc(htlc1_id, 150_000, hash_lock1, 1000)
        .expect("lock 1 succeeds");
    // Lock HTLC 2 (100,000 nano-credits, expires at HLC 500)
    let _h2 = channel
        .lock_htlc(htlc2_id, 100_000, hash_lock2, 500)
        .expect("lock 2 succeeds");

    assert_eq!(channel.locked_htlc_amount(), 250_000);
    assert_eq!(channel.available_capacity(), 250_000);

    // Cannot close while HTLCs are active
    assert_eq!(
        channel.close_cooperative(),
        Err(PaymentError::ActiveHtlcsRemaining(2))
    );

    // Claim HTLC 1 before expiry with valid pre-image
    let claimed = channel
        .claim_htlc(&htlc1_id, &preimage1)
        .expect("claim 1 succeeds");
    assert_eq!(claimed, 150_000);
    assert_eq!(channel.settled_amount, 150_000);
    assert_eq!(channel.locked_htlc_amount(), 100_000);

    // Try to refund HTLC 2 early before timeout (at HLC 400)
    assert_eq!(
        channel.refund_htlc(&htlc2_id, 400),
        Err(PaymentError::HtlcTimelockNotExpired {
            current: 400,
            unlock_at: 500
        })
    );

    // Refund HTLC 2 after timeout (at HLC 600)
    let refunded = channel
        .refund_htlc(&htlc2_id, 600)
        .expect("refund succeeds");
    assert_eq!(refunded, 100_000);
    assert_eq!(channel.locked_htlc_amount(), 0);

    // Final settlement succeeds now that no active HTLCs remain
    let (payer_final, payee_final) = channel.close_cooperative().expect("close succeeds");
    assert_eq!(payee_final, 150_000);
    assert_eq!(payer_final, 350_000);
    assert_eq!(channel.status, ChannelStatus::Settled);
}
