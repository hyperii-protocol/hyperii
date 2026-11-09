#![forbid(unsafe_code)]
//! Integration tests for Stage 117: Post-Quantum Fully Homomorphic Encryption (FHE) & Confidential State Evaluation Engine

use hyperii_crypto::{
    FheEvaluationDescriptor, FheEvaluationEngine, FheEvaluationError, HgeiV3, FHE_EVALUATION_MAGIC,
    FHE_EVALUATION_WIRE_LEN, FHE_SCHEME_BFV_DISCRETE, FHE_SCHEME_CKKS_APPROXIMATE,
    FHE_SCHEME_TFHE_BOOLEAN, FLAG_CIPHERTEXT_INGESTED, FLAG_FHE_SETTLEMENT_LATCHED,
    FLAG_HOMOMORPHIC_EVALUATED, FLAG_NOISE_BUDGET_VERIFIED, INITIAL_NOISE_BUDGET_BITS,
    MAX_FHE_EVALUATION_LATENCY_NS,
};
use std::time::{Duration, Instant};

#[test]
fn integration_stage117_fhe_eval_lifecycle() {
    let base_root = [0x33u8; 32];
    let mut engine = FheEvaluationEngine::new(base_root);
    assert_eq!(engine.current_epoch, 0);
    assert_eq!(engine.current_state_root, base_root);
    assert_eq!(engine.total_evaluations_settled, 0);

    let client = HgeiV3([0x11; 32]);
    let evaluator = HgeiV3([0x22; 32]);
    let chunks: Vec<&[u8]> = vec![b"ct.bfv.matrix.a", b"ct.bfv.matrix.b"];
    let eval_key = [0x77u8; 32];

    // Step 1: Ingest ciphertexts
    let input_root = engine
        .execute_step1_ingest_ciphertexts(
            client,
            evaluator,
            FHE_SCHEME_BFV_DISCRETE,
            &chunks,
            eval_key,
        )
        .expect("step 1 ingest ciphertexts must succeed");
    assert_ne!(input_root, [0u8; 32]);

    // Step 2: Evaluate circuit operations
    let ops: Vec<&[u8]> = vec![b"matrix.mult.1", b"vector.add.1", b"relu.approx.1"];
    let (res_commitment, rem_noise, gate_cnt) = engine
        .execute_step2_evaluate_circuit(&input_root, &ops, 3, INITIAL_NOISE_BUDGET_BITS)
        .expect("step 2 circuit evaluation must succeed");
    assert_eq!(gate_cnt, 3);
    assert!(rem_noise >= 16);
    assert_ne!(res_commitment, [0u8; 32]);

    // Step 3: Latch evaluation state into epoch 1
    let t0 = Instant::now();
    let desc = engine
        .execute_step3_latch_evaluation_state(
            client,
            evaluator,
            1,
            FHE_SCHEME_BFV_DISCRETE,
            gate_cnt,
            rem_noise,
            3,
            input_root,
            res_commitment,
            t0,
        )
        .expect("step 3 latch state must succeed");

    assert_eq!(desc.magic, FHE_EVALUATION_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_CIPHERTEXT_INGESTED
            | FLAG_HOMOMORPHIC_EVALUATED
            | FLAG_NOISE_BUDGET_VERIFIED
            | FLAG_FHE_SETTLEMENT_LATCHED
    );
    assert_eq!(desc.fhe_scheme_type, FHE_SCHEME_BFV_DISCRETE);
    assert_eq!(desc.evaluation_epoch, 1);
    assert_eq!(desc.circuit_gate_count, 3);
    assert_eq!(desc.multiplicative_depth, 3);
    assert_eq!(desc.client_identity_hgei, client);
    assert_eq!(desc.evaluator_node_hgei, evaluator);
    assert_eq!(desc.ciphertext_input_merkle_root, input_root);
    assert_eq!(desc.evaluated_result_commitment, res_commitment);
    assert_ne!(desc.post_evaluation_state_root, [0u8; 32]);
    assert_eq!(desc.reserved, [0u8; 12]);
    assert!(desc.verify_mac().is_ok());

    assert_eq!(engine.current_epoch, 1);
    assert_eq!(engine.current_state_root, desc.post_evaluation_state_root);
    assert_eq!(engine.total_evaluations_settled, 1);

    // Continuous epoch progression: Epoch 2 with TFHE_BOOLEAN
    let tfhe_chunks: Vec<&[u8]> = vec![b"ct.tfhe.gate.mux", b"ct.tfhe.gate.bootstrap"];
    let tfhe_key = [0x88u8; 32];
    let tfhe_root = engine
        .execute_step1_ingest_ciphertexts(
            client,
            evaluator,
            FHE_SCHEME_TFHE_BOOLEAN,
            &tfhe_chunks,
            tfhe_key,
        )
        .expect("step 1 epoch 2 must succeed");

    let tfhe_ops: Vec<&[u8]> = vec![b"nand.gate.eval", b"programmable.bootstrap"];
    let (tfhe_res, tfhe_noise, tfhe_cnt) = engine
        .execute_step2_evaluate_circuit(&tfhe_root, &tfhe_ops, 1, INITIAL_NOISE_BUDGET_BITS)
        .expect("step 2 epoch 2 must succeed");

    let desc_2 = engine
        .execute_step3_latch_evaluation_state(
            client,
            evaluator,
            2,
            FHE_SCHEME_TFHE_BOOLEAN,
            tfhe_cnt,
            tfhe_noise,
            1,
            tfhe_root,
            tfhe_res,
            Instant::now(),
        )
        .expect("step 3 epoch 2 must succeed");

    assert_eq!(desc_2.evaluation_epoch, 2);
    assert_eq!(desc_2.fhe_scheme_type, FHE_SCHEME_TFHE_BOOLEAN);
    assert_ne!(
        desc_2.post_evaluation_state_root,
        desc.post_evaluation_state_root
    );
    assert_eq!(engine.current_epoch, 2);
    assert_eq!(engine.total_evaluations_settled, 2);
}

#[test]
fn integration_stage117_fhe_eval_16_point_tamper_matrix() {
    let mut engine = FheEvaluationEngine::new([0x44u8; 32]);
    let client = HgeiV3([0x55; 32]);
    let evaluator = HgeiV3([0x66; 32]);
    let chunks: Vec<&[u8]> = vec![b"ct.eval.test"];
    let key = [0x99u8; 32];

    let root = engine
        .execute_step1_ingest_ciphertexts(
            client,
            evaluator,
            FHE_SCHEME_CKKS_APPROXIMATE,
            &chunks,
            key,
        )
        .unwrap();

    let ops: Vec<&[u8]> = vec![b"ckks.rot", b"ckks.mult"];
    let (res, noise, cnt) = engine
        .execute_step2_evaluate_circuit(&root, &ops, 2, INITIAL_NOISE_BUDGET_BITS)
        .unwrap();

    let desc = engine
        .execute_step3_latch_evaluation_state(
            client,
            evaluator,
            10,
            FHE_SCHEME_CKKS_APPROXIMATE,
            cnt,
            noise,
            2,
            root,
            res,
            Instant::now(),
        )
        .unwrap();

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), FHE_EVALUATION_WIRE_LEN);

    // Baseline validation must succeed
    assert!(FheEvaluationDescriptor::from_wire_bytes(&wire).is_ok());

    // 16-point single bit-flip tamper sweep across the 240-byte wire descriptor
    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        7,   // fhe_scheme_type[1]
        11,  // evaluation_epoch[3]
        15,  // circuit_gate_count[3]
        19,  // noise_budget_remaining_bits[3]
        27,  // multiplicative_depth[7]
        35,  // execution_latency_ns[7]
        45,  // client_identity_hgei[9]
        75,  // evaluator_node_hgei[7]
        110, // ciphertext_input_merkle_root[10]
        140, // evaluated_result_commitment[8]
        175, // post_evaluation_state_root[11]
        198, // reserved[2]
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x01; // single-bit flip
        let res = FheEvaluationDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at wire offset {offset} MUST be cryptographically rejected"
        );
    }

    // Also verify explicit MAC mutation is rejected
    let mut tampered_mac = wire;
    tampered_mac[225] ^= 0x01;
    assert_eq!(
        FheEvaluationDescriptor::from_wire_bytes(&tampered_mac).unwrap_err(),
        FheEvaluationError::MacVerificationFailed
    );
}

#[test]
fn integration_stage117_fhe_eval_latency_slo_and_regression_enforcement() {
    let mut engine = FheEvaluationEngine::new([0x88u8; 32]);
    let client = HgeiV3([0xAA; 32]);
    let evaluator = HgeiV3([0xBB; 32]);
    let chunks: Vec<&[u8]> = vec![b"ct.sample"];
    let root = engine
        .execute_step1_ingest_ciphertexts(
            client,
            evaluator,
            FHE_SCHEME_BFV_DISCRETE,
            &chunks,
            [0x12; 32],
        )
        .unwrap();

    let ops: Vec<&[u8]> = vec![b"op1"];
    let (res, noise, cnt) = engine
        .execute_step2_evaluate_circuit(&root, &ops, 1, INITIAL_NOISE_BUDGET_BITS)
        .unwrap();

    // 1. Advance to epoch 5
    let desc = engine.execute_step3_latch_evaluation_state(
        client,
        evaluator,
        5,
        FHE_SCHEME_BFV_DISCRETE,
        cnt,
        noise,
        1,
        root,
        res,
        Instant::now(),
    );
    assert!(desc.is_ok());

    // 2. Epoch regression rejection: attempting epoch 5 again must fail
    let reg_err = engine.execute_step3_latch_evaluation_state(
        client,
        evaluator,
        5,
        FHE_SCHEME_BFV_DISCRETE,
        cnt,
        noise,
        1,
        root,
        res,
        Instant::now(),
    );
    assert_eq!(
        reg_err.unwrap_err(),
        FheEvaluationError::InvalidEpochProgression {
            previous: 5,
            attempted: 5,
        }
    );

    // 3. Buffer underflow check
    let short_buf = [0u8; 180];
    let underflow_err = FheEvaluationDescriptor::from_wire_bytes(&short_buf);
    assert_eq!(
        underflow_err.unwrap_err(),
        FheEvaluationError::BufferUnderflow {
            required: FHE_EVALUATION_WIRE_LEN,
            actual: 180,
        }
    );

    // 4. Latency SLO exceeded check
    let past_start = Instant::now() - Duration::from_millis(25);
    let slo_err = engine.execute_step3_latch_evaluation_state(
        client,
        evaluator,
        6,
        FHE_SCHEME_BFV_DISCRETE,
        cnt,
        noise,
        1,
        root,
        res,
        past_start,
    );
    match slo_err {
        Err(FheEvaluationError::LatencySloExceeded { elapsed_ns, max_ns }) => {
            assert!(elapsed_ns >= 25_000_000);
            assert_eq!(max_ns, MAX_FHE_EVALUATION_LATENCY_NS);
        }
        other => panic!("Expected LatencySloExceeded, got {:?}", other),
    }
}
