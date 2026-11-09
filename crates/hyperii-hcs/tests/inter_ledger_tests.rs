#![forbid(unsafe_code)]
//! Integration tests for Stage 110: Inter-Ledger Atomic Settlement & Cryptographic Escrow Bridge

use hyperii_crypto::{blake3_hash, HgeiV3};
use hyperii_hcs::{
    InterLedgerDescriptor, InterLedgerEngine, InterLedgerError, FLAG_CLEARING_WITNESS_VERIFIED,
    FLAG_ESCROW_RESERVE_LOCKED, FLAG_INTER_LEDGER_SETTLEMENT_LATCHED, FLAG_PREIMAGE_REVEALED,
    INTER_LEDGER_MAGIC, INTER_LEDGER_WIRE_LEN, MAX_INTER_LEDGER_LATENCY_NS,
};
use std::time::{Duration, Instant};

#[test]
fn integration_stage110_inter_ledger_lifecycle() {
    let initial_root = [0x5Au8; 32];
    let mut engine = InterLedgerEngine::new(initial_root);
    assert_eq!(engine.current_epoch, 0);
    assert_eq!(engine.current_state_root, initial_root);

    let sender = HgeiV3([0x11u8; 32]);
    let recipient = HgeiV3([0x22u8; 32]);
    let asset_id = 42u16;
    let transfer_amount = 5_000_000u64;
    let timelock_fence = 1_800_000u64; // 1800s in milliseconds

    // Secret preimage and its hash commitment
    let secret_preimage = b"hyperii_top_secret_inter_ledger_atomic_preimage_2026_val";
    let preimage_hash = blake3_hash(secret_preimage);

    // Step 1: Lock source ledger escrow reserve
    let escrow_lock_hash = engine
        .execute_step1_lock_escrow_reserve(
            sender,
            recipient,
            asset_id,
            transfer_amount,
            timelock_fence,
            &preimage_hash,
        )
        .expect("step 1 lock reserve must succeed");
    assert_ne!(escrow_lock_hash, [0u8; 32]);

    // Step 2: Verify clearing witness signatures
    let dest_receipt = b"destination_ledger_tx_inclusion_receipt_0xfe77bb44";
    let witness_sigs: [([u8; 32], [u8; 64]); 3] = [
        ([0x01u8; 32], [0x11u8; 64]),
        ([0x02u8; 32], [0x22u8; 64]),
        ([0x03u8; 32], [0x33u8; 64]),
    ];
    let witness_cert = engine
        .execute_step2_verify_clearing_witness(&escrow_lock_hash, dest_receipt, &witness_sigs, 2)
        .expect("step 2 witness verification must succeed");
    assert_ne!(witness_cert, [0u8; 32]);

    // Step 3: Reveal preimage and settle atomic clearing
    let start_time = Instant::now();
    let desc = engine
        .execute_step3_settle_atomic_clearing(
            sender,
            recipient,
            asset_id,
            transfer_amount,
            timelock_fence,
            secret_preimage,
            &preimage_hash,
            escrow_lock_hash,
            witness_cert,
            1,
            start_time,
        )
        .expect("step 3 settle clearing must succeed");

    assert_eq!(desc.magic, INTER_LEDGER_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_ESCROW_RESERVE_LOCKED
            | FLAG_CLEARING_WITNESS_VERIFIED
            | FLAG_PREIMAGE_REVEALED
            | FLAG_INTER_LEDGER_SETTLEMENT_LATCHED
    );
    assert_eq!(desc.settlement_asset_id, asset_id);
    assert_eq!(desc.settlement_epoch, 1);
    assert_eq!(desc.transfer_amount, transfer_amount);
    assert_eq!(desc.timelock_expiry_fence, timelock_fence);
    assert_eq!(desc.sender_hgei, sender);
    assert_eq!(desc.recipient_hgei, recipient);
    assert_eq!(desc.escrow_lock_hash, escrow_lock_hash);
    assert_eq!(desc.frost_witness_certificate, witness_cert);
    assert_ne!(desc.post_clearing_state_root, [0u8; 32]);
    assert_eq!(engine.current_epoch, 1);
    assert_eq!(engine.current_state_root, desc.post_clearing_state_root);

    // Wire serialization roundtrip
    let wire_bytes = desc.to_wire_bytes();
    assert_eq!(wire_bytes.len(), INTER_LEDGER_WIRE_LEN);
    let parsed = InterLedgerDescriptor::from_wire_bytes(&wire_bytes).expect("wire parse ok");
    assert_eq!(parsed, desc);

    // Continuous epoch progression (epoch 2)
    let secret_2 = b"hyperii_preimage_epoch_2_val_778899";
    let hash_2 = blake3_hash(secret_2);
    let escrow_2 = engine
        .execute_step1_lock_escrow_reserve(
            sender,
            recipient,
            asset_id,
            2_000_000,
            timelock_fence,
            &hash_2,
        )
        .expect("step 1 epoch 2 ok");
    let cert_2 = engine
        .execute_step2_verify_clearing_witness(&escrow_2, b"dest_receipt_2", &witness_sigs, 2)
        .expect("step 2 epoch 2 ok");
    let desc_2 = engine
        .execute_step3_settle_atomic_clearing(
            sender,
            recipient,
            asset_id,
            2_000_000,
            timelock_fence,
            secret_2,
            &hash_2,
            escrow_2,
            cert_2,
            2,
            Instant::now(),
        )
        .expect("step 3 epoch 2 ok");

    assert_eq!(desc_2.settlement_epoch, 2);
    assert_eq!(engine.current_epoch, 2);
    assert_ne!(
        desc_2.post_clearing_state_root,
        desc.post_clearing_state_root
    );
}

#[test]
fn integration_stage110_inter_ledger_16_point_tamper_matrix() {
    let sender = HgeiV3([0x31u8; 32]);
    let recipient = HgeiV3([0x32u8; 32]);
    let secret = b"tamper_test_secret_preimage";
    let preimage_hash = blake3_hash(secret);

    let mut engine = InterLedgerEngine::new([0x88u8; 32]);
    let escrow = engine
        .execute_step1_lock_escrow_reserve(sender, recipient, 1, 10_000, 3600, &preimage_hash)
        .expect("step 1 ok");
    let sigs = [([0x10u8; 32], [0x20u8; 64])];
    let cert = engine
        .execute_step2_verify_clearing_witness(&escrow, b"receipt", &sigs, 1)
        .expect("step 2 ok");

    let desc = engine
        .execute_step3_settle_atomic_clearing(
            sender,
            recipient,
            1,
            10_000,
            3600,
            secret,
            &preimage_hash,
            escrow,
            cert,
            1,
            Instant::now(),
        )
        .expect("step 3 ok");

    let canonical_wire = desc.to_wire_bytes();

    // 16 strategic tamper byte offsets across the 240-byte wire layout
    let test_indices: [usize; 16] = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version byte
        5,   // Stage flags byte
        7,   // Asset ID
        11,  // Epoch
        19,  // Amount
        27,  // Timelock
        35,  // Execution latency
        45,  // Sender HGEI byte
        75,  // Recipient HGEI byte
        110, // Escrow lock hash byte
        140, // Witness cert byte
        170, // State root byte
        200, // Reserved byte
        220, // MAC byte
    ];

    for &idx in &test_indices {
        let mut corrupted = canonical_wire;
        corrupted[idx] ^= 0x01; // single-bit flip
        let res = InterLedgerDescriptor::from_wire_bytes(&corrupted);
        assert!(
            res.is_err(),
            "Corrupted byte at index {idx} must be rejected by cryptographic validation"
        );
    }
}

#[test]
fn integration_stage110_inter_ledger_latency_slo_and_regression_enforcement() {
    let sender = HgeiV3([0xAAu8; 32]);
    let recipient = HgeiV3([0xBBu8; 32]);
    let secret = b"invariants_secret_preimage";
    let preimage_hash = blake3_hash(secret);

    let mut engine = InterLedgerEngine::new([0x01u8; 32]);

    // 1. Identical counterparties
    let err_id =
        engine.execute_step1_lock_escrow_reserve(sender, sender, 1, 1_000, 3600, &preimage_hash);
    assert_eq!(err_id, Err(InterLedgerError::IdenticalCounterparties));

    // 2. Zero transfer amount
    let err_amt =
        engine.execute_step1_lock_escrow_reserve(sender, recipient, 1, 0, 3600, &preimage_hash);
    assert_eq!(err_amt, Err(InterLedgerError::ZeroTransferAmount));

    // 3. Zero timelock fence
    let err_tl =
        engine.execute_step1_lock_escrow_reserve(sender, recipient, 1, 1_000, 0, &preimage_hash);
    assert_eq!(err_tl, Err(InterLedgerError::ZeroTimelockFence));

    // 4. Zero preimage hash
    let err_hash =
        engine.execute_step1_lock_escrow_reserve(sender, recipient, 1, 1_000, 3600, &[0u8; 32]);
    assert_eq!(err_hash, Err(InterLedgerError::ZeroPreimageHash));

    // 5. Empty witness signatures
    let escrow = engine
        .execute_step1_lock_escrow_reserve(sender, recipient, 1, 1_000, 3600, &preimage_hash)
        .expect("step 1 ok");
    let err_empty_wit = engine.execute_step2_verify_clearing_witness(&escrow, b"receipt", &[], 1);
    assert_eq!(err_empty_wit, Err(InterLedgerError::EmptyWitnessSignatures));

    // 6. Insufficient witness quorum
    let single_sig = [([0x01u8; 32], [0x02u8; 64])];
    let err_quorum =
        engine.execute_step2_verify_clearing_witness(&escrow, b"receipt", &single_sig, 3);
    assert_eq!(
        err_quorum,
        Err(InterLedgerError::InsufficientWitnessQuorum {
            collected: 1,
            threshold: 3
        })
    );

    let cert = engine
        .execute_step2_verify_clearing_witness(&escrow, b"receipt", &single_sig, 1)
        .expect("witness ok");

    // 7. Invalid preimage verification
    let wrong_preimage = b"wrong_secret_preimage_guess";
    let err_preimage = engine.execute_step3_settle_atomic_clearing(
        sender,
        recipient,
        1,
        1_000,
        3600,
        wrong_preimage,
        &preimage_hash,
        escrow,
        cert,
        1,
        Instant::now(),
    );
    assert_eq!(
        err_preimage,
        Err(InterLedgerError::PreimageVerificationFailed)
    );

    // 8. Settle epoch 1 ok
    let _desc = engine
        .execute_step3_settle_atomic_clearing(
            sender,
            recipient,
            1,
            1_000,
            3600,
            secret,
            &preimage_hash,
            escrow,
            cert,
            1,
            Instant::now(),
        )
        .expect("epoch 1 ok");

    // 9. Monotonic epoch regression (attempting epoch 1 again, or 0)
    let err_epoch = engine.execute_step3_settle_atomic_clearing(
        sender,
        recipient,
        1,
        1_000,
        3600,
        secret,
        &preimage_hash,
        escrow,
        cert,
        1,
        Instant::now(),
    );
    assert_eq!(
        err_epoch,
        Err(InterLedgerError::InvalidEpochProgression {
            previous: 1,
            attempted: 1,
        })
    );

    // 10. Latency SLO exceeded
    let simulated_past_start = Instant::now() - Duration::from_millis(15);
    let err_slo = engine.execute_step3_settle_atomic_clearing(
        sender,
        recipient,
        1,
        1_000,
        3600,
        secret,
        &preimage_hash,
        escrow,
        cert,
        2,
        simulated_past_start,
    );
    match err_slo {
        Err(InterLedgerError::LatencySloExceeded { elapsed_ns, max_ns }) => {
            assert!(elapsed_ns >= 15_000_000);
            assert_eq!(max_ns, MAX_INTER_LEDGER_LATENCY_NS);
        }
        other => panic!("Expected LatencySloExceeded, got {other:?}"),
    }

    // 11. Buffer underflow
    let short_buffer = [0u8; 200];
    let err_underflow = InterLedgerDescriptor::from_wire_bytes(&short_buffer);
    assert_eq!(
        err_underflow,
        Err(InterLedgerError::BufferUnderflow {
            required: 240,
            actual: 200,
        })
    );
}
