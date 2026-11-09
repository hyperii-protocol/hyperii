#![forbid(unsafe_code)]
//! Integration tests for Stage 112: Zero-Knowledge Account Abstraction & Ephemeral Session Key Delegation Engine

use hyperii_crypto::HgeiV3;
use hyperii_hcs::{
    AccountAbstractionDescriptor, AccountAbstractionEngine, AccountAbstractionError,
    ACCOUNT_ABSTRACTION_MAGIC, ACCOUNT_ABSTRACTION_WIRE_LEN, FLAG_AA_SETTLEMENT_LATCHED,
    FLAG_EXECUTION_BUNDLED, FLAG_USER_OP_INGESTED, FLAG_VALIDATION_RULE_EVALUATED,
    MAX_ACCOUNT_ABSTRACTION_LATENCY_NS, RULE_ENCLAVE_BIOMETRIC, RULE_SESSION_KEY_DELEGATION,
    RULE_THRESHOLD_MULTISIG, RULE_WEBAUTHN_PASSKEY,
};
use std::time::{Duration, Instant};

#[test]
fn integration_stage112_account_abstraction_lifecycle() {
    let initial_root = [0x55u8; 32];
    let mut engine = AccountAbstractionEngine::new(initial_root);
    assert_eq!(engine.current_nonce, 0);
    assert_eq!(engine.current_state_root, initial_root);

    let sender = HgeiV3([0x10u8; 32]);
    let session = HgeiV3([0x20u8; 32]);
    let paymaster = HgeiV3([0x30u8; 32]);
    let call_data = b"transfer(recipient=0x40, amount=1_000_000, memo=salary)";
    let rule_id = RULE_SESSION_KEY_DELEGATION;
    let nonce = 1u32;
    let gas_limit = 200_000u64;
    let gas_price = 30u64;

    // Step 1: Ingest UserOp
    let user_op_digest = engine
        .execute_step1_ingest_user_op(
            sender, session, paymaster, rule_id, nonce, gas_limit, gas_price, call_data,
        )
        .expect("step 1 ingest must succeed");
    assert_ne!(user_op_digest, [0u8; 32]);

    // Step 2: Evaluate validation rule
    let proof = b"session_key_ed25519_ml_dsa_hybrid_authorization_proof_0xca77";
    let validation_root = engine
        .execute_step2_evaluate_validation_rule(&user_op_digest, rule_id, proof)
        .expect("step 2 validation must succeed");
    assert_ne!(validation_root, [0u8; 32]);

    // Step 3: Execute bundled call and latch state
    let start_time = Instant::now();
    let gas_spent = 85_000u64;
    let desc = engine
        .execute_step3_execute_user_op_and_latch(
            sender,
            session,
            paymaster,
            rule_id,
            nonce,
            gas_limit,
            gas_price,
            gas_spent,
            user_op_digest,
            validation_root,
            start_time,
        )
        .expect("step 3 execute must succeed");

    assert_eq!(desc.magic, ACCOUNT_ABSTRACTION_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_USER_OP_INGESTED
            | FLAG_VALIDATION_RULE_EVALUATED
            | FLAG_EXECUTION_BUNDLED
            | FLAG_AA_SETTLEMENT_LATCHED
    );
    assert_eq!(desc.validation_rule_id, rule_id);
    assert_eq!(desc.account_nonce, nonce);
    assert_eq!(desc.gas_limit, gas_limit);
    assert_eq!(desc.gas_price, gas_price);
    assert_eq!(desc.sender_account_hgei, sender);
    assert_eq!(desc.session_key_hgei, session);
    assert_eq!(desc.paymaster_hgei, paymaster);
    assert_eq!(desc.user_op_digest, user_op_digest);
    assert_ne!(desc.post_execution_state_root, [0u8; 32]);
    assert_eq!(engine.current_nonce, nonce);
    assert_eq!(engine.current_state_root, desc.post_execution_state_root);

    // Wire roundtrip
    let wire_bytes = desc.to_wire_bytes();
    assert_eq!(wire_bytes.len(), ACCOUNT_ABSTRACTION_WIRE_LEN);
    let parsed = AccountAbstractionDescriptor::from_wire_bytes(&wire_bytes).expect("wire parse ok");
    assert_eq!(parsed, desc);

    // Continuous nonce progression (nonce 2)
    let call_data_2 = b"mint_nft(collection=0x88, id=42)";
    let digest_2 = engine
        .execute_step1_ingest_user_op(
            sender,
            session,
            paymaster,
            rule_id,
            2,
            gas_limit,
            gas_price,
            call_data_2,
        )
        .expect("step 1 nonce 2 ok");
    let val_2 = engine
        .execute_step2_evaluate_validation_rule(&digest_2, rule_id, b"proof_nonce_2")
        .expect("step 2 nonce 2 ok");
    let desc_2 = engine
        .execute_step3_execute_user_op_and_latch(
            sender,
            session,
            paymaster,
            rule_id,
            2,
            gas_limit,
            gas_price,
            60_000,
            digest_2,
            val_2,
            Instant::now(),
        )
        .expect("step 3 nonce 2 ok");

    assert_eq!(desc_2.account_nonce, 2);
    assert_eq!(engine.current_nonce, 2);
    assert_ne!(
        desc_2.post_execution_state_root,
        desc.post_execution_state_root
    );
}

#[test]
fn integration_stage112_account_abstraction_16_point_tamper_matrix() {
    let sender = HgeiV3([0xAAu8; 32]);
    let session = HgeiV3([0xBBu8; 32]);
    let paymaster = HgeiV3([0xCCu8; 32]);
    let mut engine = AccountAbstractionEngine::new([0x33u8; 32]);

    let digest = engine
        .execute_step1_ingest_user_op(
            sender,
            session,
            paymaster,
            RULE_WEBAUTHN_PASSKEY,
            1,
            100_000,
            20,
            b"tamper_test_call",
        )
        .unwrap();
    let val_root = engine
        .execute_step2_evaluate_validation_rule(&digest, RULE_WEBAUTHN_PASSKEY, b"proof_sig")
        .unwrap();
    let desc = engine
        .execute_step3_execute_user_op_and_latch(
            sender,
            session,
            paymaster,
            RULE_WEBAUTHN_PASSKEY,
            1,
            100_000,
            20,
            35_000,
            digest,
            val_root,
            Instant::now(),
        )
        .unwrap();

    let canonical_wire = desc.to_wire_bytes();

    // 16 strategic tamper byte offsets across the 240-byte wire layout
    let test_indices: [usize; 16] = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version byte
        5,   // Stage flags byte
        7,   // Validation rule ID byte
        11,  // Nonce byte
        19,  // Gas limit byte
        27,  // Gas price byte
        35,  // Execution latency byte
        45,  // Sender HGEI byte
        75,  // Session key HGEI byte
        105, // Paymaster HGEI byte
        135, // UserOp digest byte
        165, // State root byte
        200, // Reserved byte
        225, // MAC byte
    ];

    for &idx in &test_indices {
        let mut corrupted = canonical_wire;
        corrupted[idx] ^= 0x01; // single-bit flip
        let res = AccountAbstractionDescriptor::from_wire_bytes(&corrupted);
        assert!(
            res.is_err(),
            "Corrupted byte at index {idx} must be rejected by cryptographic validation"
        );
    }
}

#[test]
fn integration_stage112_account_abstraction_latency_slo_and_regression_enforcement() {
    let sender = HgeiV3([0x01u8; 32]);
    let session = HgeiV3([0x02u8; 32]);
    let paymaster = HgeiV3([0x03u8; 32]);
    let mut engine = AccountAbstractionEngine::new([0x99u8; 32]);

    // 1. Zero gas limit
    let err_limit = engine.execute_step1_ingest_user_op(
        sender,
        session,
        paymaster,
        RULE_THRESHOLD_MULTISIG,
        1,
        0,
        20,
        b"call",
    );
    assert_eq!(err_limit, Err(AccountAbstractionError::ZeroGasLimit));

    // 2. Zero gas price
    let err_price = engine.execute_step1_ingest_user_op(
        sender,
        session,
        paymaster,
        RULE_THRESHOLD_MULTISIG,
        1,
        100_000,
        0,
        b"call",
    );
    assert_eq!(err_price, Err(AccountAbstractionError::ZeroGasPrice));

    // 3. Empty call data
    let err_call = engine.execute_step1_ingest_user_op(
        sender,
        session,
        paymaster,
        RULE_THRESHOLD_MULTISIG,
        1,
        100_000,
        20,
        &[],
    );
    assert_eq!(err_call, Err(AccountAbstractionError::EmptyCallData));

    let digest = engine
        .execute_step1_ingest_user_op(
            sender,
            session,
            paymaster,
            RULE_THRESHOLD_MULTISIG,
            1,
            100_000,
            20,
            b"valid_call",
        )
        .unwrap();

    // 4. Empty validation proof
    let err_proof =
        engine.execute_step2_evaluate_validation_rule(&digest, RULE_THRESHOLD_MULTISIG, &[]);
    assert_eq!(
        err_proof,
        Err(AccountAbstractionError::EmptyValidationProof)
    );

    // 5. Unsupported validation rule ID
    let err_rule = engine.execute_step2_evaluate_validation_rule(&digest, 9999, b"proof");
    assert_eq!(
        err_rule,
        Err(AccountAbstractionError::ValidationRuleFailed { rule_id: 9999 })
    );

    // Verify all 4 valid rule IDs evaluate successfully
    let val_multisig = engine
        .execute_step2_evaluate_validation_rule(&digest, RULE_THRESHOLD_MULTISIG, b"sig_ms")
        .expect("multisig ok");
    let _val_passkey = engine
        .execute_step2_evaluate_validation_rule(&digest, RULE_WEBAUTHN_PASSKEY, b"sig_pk")
        .expect("passkey ok");
    let _val_delegation = engine
        .execute_step2_evaluate_validation_rule(&digest, RULE_SESSION_KEY_DELEGATION, b"sig_del")
        .expect("delegation ok");
    let _val_biometric = engine
        .execute_step2_evaluate_validation_rule(&digest, RULE_ENCLAVE_BIOMETRIC, b"sig_bio")
        .expect("biometric ok");

    // 6. Gas limit exceeded
    let err_gas = engine.execute_step3_execute_user_op_and_latch(
        sender,
        session,
        paymaster,
        RULE_THRESHOLD_MULTISIG,
        1,
        100_000,
        20,
        150_000,
        digest,
        val_multisig,
        Instant::now(),
    );
    assert_eq!(
        err_gas,
        Err(AccountAbstractionError::GasLimitExceeded {
            gas_spent: 150_000,
            gas_limit: 100_000,
        })
    );

    // 7. Settle nonce 1 ok
    let _desc = engine
        .execute_step3_execute_user_op_and_latch(
            sender,
            session,
            paymaster,
            RULE_THRESHOLD_MULTISIG,
            1,
            100_000,
            20,
            40_000,
            digest,
            val_multisig,
            Instant::now(),
        )
        .unwrap();

    // 8. Monotonic nonce regression
    let err_nonce = engine.execute_step3_execute_user_op_and_latch(
        sender,
        session,
        paymaster,
        RULE_THRESHOLD_MULTISIG,
        1,
        100_000,
        20,
        40_000,
        digest,
        val_multisig,
        Instant::now(),
    );
    assert_eq!(
        err_nonce,
        Err(AccountAbstractionError::InvalidNonceProgression {
            previous: 1,
            attempted: 1,
        })
    );

    // 9. Latency SLO exceeded
    let simulated_past_start = Instant::now() - Duration::from_millis(15);
    let err_slo = engine.execute_step3_execute_user_op_and_latch(
        sender,
        session,
        paymaster,
        RULE_THRESHOLD_MULTISIG,
        2,
        100_000,
        20,
        40_000,
        digest,
        val_multisig,
        simulated_past_start,
    );
    match err_slo {
        Err(AccountAbstractionError::LatencySloExceeded { elapsed_ns, max_ns }) => {
            assert!(elapsed_ns >= 15_000_000);
            assert_eq!(max_ns, MAX_ACCOUNT_ABSTRACTION_LATENCY_NS);
        }
        other => panic!("Expected LatencySloExceeded, got {other:?}"),
    }

    // 10. Buffer underflow
    let short_buf = [0u8; 200];
    let err_buf = AccountAbstractionDescriptor::from_wire_bytes(&short_buf);
    assert_eq!(
        err_buf,
        Err(AccountAbstractionError::BufferUnderflow {
            required: 240,
            actual: 200,
        })
    );
}
