#![forbid(unsafe_code)]
//! Integration tests for Stage 115: Verifiable AI Model Weight Attestation & Inference Guard Engine
//!
//! Validates:
//! 1. End-to-end 3-step lifecycle execution across multiple attestation nonces and quantization modes.
//! 2. 16-point byte-level tamper matrix and keyed BLAKE3 MAC security.
//! 3. Latency SLO (< 10.0 ms), nonce monotonicity ($N_{i+1} > N_i$), and quantization guard validation.

use hyperii_crypto::HgeiV3;
use hyperii_hcs::{
    AiWeightAttestationDescriptor, AiWeightAttestationEngine, AiWeightAttestationError,
    AI_WEIGHT_ATTESTATION_MAGIC, AI_WEIGHT_ATTESTATION_WIRE_LEN,
    FLAG_ATTESTATION_SETTLEMENT_LATCHED, FLAG_INFERENCE_GUARD_PROVED, FLAG_QUANTIZATION_VERIFIED,
    FLAG_WEIGHT_HASH_COMMITTED, MAX_AI_WEIGHT_ATTESTATION_LATENCY_NS, QUANT_FP8_E4M3,
    QUANT_INT4_AWQ, QUANT_INT8_SYMMETRIC,
};
use std::time::Instant;

#[test]
fn integration_stage115_ai_weight_attestation_lifecycle() {
    let provider = HgeiV3([0x41; 32]);
    let worker = HgeiV3([0x42; 32]);
    let mut engine = AiWeightAttestationEngine::new([0x88; 32]);

    // -------------------------------------------------------------
    // Attestation Nonce 1: INT8 Symmetric Quantization (7B Model)
    // -------------------------------------------------------------
    let chunk1 = [0x11u8; 256];
    let chunk2 = [0x22u8; 256];
    let chunks: [&[u8]; 2] = [&chunk1, &chunk2];

    let act1 = [0xAAu8; 64];
    let act2 = [0xBBu8; 64];
    let acts: [&[u8]; 2] = [&act1, &act2];

    let guard_proof_1 = b"zk_snark_proof_activation_monotonicity_0xcafe";
    let start_1 = Instant::now();

    // Step 1: Commit Weights
    let root_1 = engine
        .execute_step1_commit_weight_chunks(
            provider,
            worker,
            QUANT_INT8_SYMMETRIC,
            7_000_000_000,
            &chunks,
        )
        .expect("nonce 1 step 1 must succeed");
    assert_ne!(root_1, [0u8; 32]);

    // Step 2: Verify Activation Receipt
    let receipt_1 = engine
        .execute_step2_verify_activation_receipt(&root_1, &acts, guard_proof_1)
        .expect("nonce 1 step 2 must succeed");
    assert_ne!(receipt_1, [0u8; 32]);

    // Step 3: Latch Attestation
    let desc_1 = engine
        .execute_step3_latch_attestation_state(
            provider,
            worker,
            1,
            QUANT_INT8_SYMMETRIC,
            7_000_000_000,
            2,
            root_1,
            receipt_1,
            start_1,
        )
        .expect("nonce 1 step 3 must succeed");

    assert_eq!(desc_1.magic, AI_WEIGHT_ATTESTATION_MAGIC);
    assert_eq!(desc_1.version, 1);
    assert_eq!(
        desc_1.stage_flags,
        FLAG_WEIGHT_HASH_COMMITTED
            | FLAG_QUANTIZATION_VERIFIED
            | FLAG_INFERENCE_GUARD_PROVED
            | FLAG_ATTESTATION_SETTLEMENT_LATCHED
    );
    assert_eq!(desc_1.attestation_nonce, 1);
    assert_eq!(desc_1.quantization_mode, QUANT_INT8_SYMMETRIC);
    assert_eq!(desc_1.model_parameter_count, 7_000_000_000);
    assert_eq!(engine.current_nonce, 1);
    assert_eq!(engine.total_inferences_attested, 1);

    let wire_1 = desc_1.to_wire_bytes();
    assert_eq!(wire_1.len(), AI_WEIGHT_ATTESTATION_WIRE_LEN);
    let decoded_1 = AiWeightAttestationDescriptor::from_wire_bytes(&wire_1).expect("wire decode");
    assert_eq!(decoded_1, desc_1);

    // -------------------------------------------------------------
    // Attestation Nonce 2: FP8 E4M3 Quantization (70B Model)
    // -------------------------------------------------------------
    let chunk3 = [0x33u8; 256];
    let chunks_2: [&[u8]; 1] = [&chunk3];
    let act3 = [0xCCu8; 128];
    let acts_2: [&[u8]; 1] = [&act3];
    let guard_proof_2 = b"zk_snark_proof_fp8_activation_integrity_0xbeef";
    let start_2 = Instant::now();

    let root_2 = engine
        .execute_step1_commit_weight_chunks(
            provider,
            worker,
            QUANT_FP8_E4M3,
            70_000_000_000,
            &chunks_2,
        )
        .expect("nonce 2 step 1 must succeed");
    assert_ne!(root_2, root_1);

    let receipt_2 = engine
        .execute_step2_verify_activation_receipt(&root_2, &acts_2, guard_proof_2)
        .expect("nonce 2 step 2 must succeed");
    assert_ne!(receipt_2, receipt_1);

    let desc_2 = engine
        .execute_step3_latch_attestation_state(
            provider,
            worker,
            2,
            QUANT_FP8_E4M3,
            70_000_000_000,
            1,
            root_2,
            receipt_2,
            start_2,
        )
        .expect("nonce 2 step 3 must succeed");

    assert_eq!(desc_2.attestation_nonce, 2);
    assert_eq!(desc_2.quantization_mode, QUANT_FP8_E4M3);
    assert_eq!(desc_2.model_parameter_count, 70_000_000_000);
    assert_eq!(engine.current_nonce, 2);
    assert_eq!(engine.total_inferences_attested, 2);
    assert_ne!(
        desc_2.post_attestation_state_root,
        desc_1.post_attestation_state_root
    );
}

#[test]
fn integration_stage115_ai_weight_attestation_16_point_tamper_matrix() {
    let provider = HgeiV3([0x61; 32]);
    let worker = HgeiV3([0x62; 32]);
    let mut engine = AiWeightAttestationEngine::new([0x33; 32]);

    let chunk = [0x55u8; 128];
    let act = [0x77u8; 64];
    let start = Instant::now();

    let root = engine
        .execute_step1_commit_weight_chunks(
            provider,
            worker,
            QUANT_INT4_AWQ,
            14_000_000_000,
            &[&chunk],
        )
        .unwrap();

    let receipt = engine
        .execute_step2_verify_activation_receipt(&root, &[&act], b"guard_proof")
        .unwrap();

    let desc = engine
        .execute_step3_latch_attestation_state(
            provider,
            worker,
            1,
            QUANT_INT4_AWQ,
            14_000_000_000,
            1,
            root,
            receipt,
            start,
        )
        .unwrap();

    let wire = desc.to_wire_bytes();

    // 16 discrete tamper offsets across headers, metrics, endpoints, roots, and MAC
    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Stage flags
        7,   // Quantization mode byte
        10,  // Attestation nonce byte
        16,  // Parameter count byte
        24,  // Activation checkpoint count byte
        32,  // Latency NS byte
        45,  // Provider HGEI byte
        75,  // Worker HGEI byte
        110, // Weight Merkle root byte
        140, // Activation receipt byte
        170, // Post attestation root byte
        200, // Reserved area byte
        230, // MAC signature byte
    ];

    assert_eq!(tamper_offsets.len(), 16);

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x3D;
        let res = AiWeightAttestationDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail cryptographic validation"
        );
    }
}

#[test]
fn integration_stage115_ai_weight_attestation_latency_slo_and_regression_enforcement() {
    let provider = HgeiV3([0x81; 32]);
    let worker = HgeiV3([0x82; 32]);
    let mut engine = AiWeightAttestationEngine::new([0x12; 32]);

    let chunk = [0x99u8; 64];
    let act = [0x44u8; 32];
    let proof = b"activation_proof";

    // 1. Latency SLO check
    let start = Instant::now();
    let root = engine
        .execute_step1_commit_weight_chunks(
            provider,
            worker,
            QUANT_INT8_SYMMETRIC,
            8_000_000_000,
            &[&chunk],
        )
        .unwrap();
    let receipt = engine
        .execute_step2_verify_activation_receipt(&root, &[&act], proof)
        .unwrap();
    let desc = engine
        .execute_step3_latch_attestation_state(
            provider,
            worker,
            1,
            QUANT_INT8_SYMMETRIC,
            8_000_000_000,
            1,
            root,
            receipt,
            start,
        )
        .unwrap();

    assert!(desc.execution_latency_ns < MAX_AI_WEIGHT_ATTESTATION_LATENCY_NS);

    // 2. Nonce progression regression (attempting same nonce 1)
    let start2 = Instant::now();
    let err_reg = engine.execute_step3_latch_attestation_state(
        provider,
        worker,
        1,
        QUANT_INT8_SYMMETRIC,
        8_000_000_000,
        1,
        root,
        receipt,
        start2,
    );
    assert_eq!(
        err_reg,
        Err(AiWeightAttestationError::InvalidNonceProgression {
            previous: 1,
            attempted: 1,
        })
    );

    // 3. Nonce progression rollback (attempting nonce 0)
    let start3 = Instant::now();
    let err_roll = engine.execute_step3_latch_attestation_state(
        provider,
        worker,
        0,
        QUANT_INT8_SYMMETRIC,
        8_000_000_000,
        1,
        root,
        receipt,
        start3,
    );
    assert_eq!(
        err_roll,
        Err(AiWeightAttestationError::InvalidNonceProgression {
            previous: 1,
            attempted: 0,
        })
    );

    // 4. Unsupported quantization mode
    let err_quant =
        engine.execute_step1_commit_weight_chunks(provider, worker, 99, 8_000_000_000, &[&chunk]);
    assert_eq!(
        err_quant,
        Err(AiWeightAttestationError::UnsupportedQuantization(99))
    );

    // 5. Zero model parameter count
    let err_param = engine.execute_step1_commit_weight_chunks(
        provider,
        worker,
        QUANT_INT8_SYMMETRIC,
        0,
        &[&chunk],
    );
    assert_eq!(
        err_param,
        Err(AiWeightAttestationError::ZeroModelParameters)
    );

    // 6. Identical parties
    let err_ident = engine.execute_step1_commit_weight_chunks(
        provider,
        provider,
        QUANT_INT8_SYMMETRIC,
        8_000_000_000,
        &[&chunk],
    );
    assert_eq!(err_ident, Err(AiWeightAttestationError::IdenticalParties));

    // 7. Empty weight chunks
    let err_empty_chunks = engine.execute_step1_commit_weight_chunks(
        provider,
        worker,
        QUANT_INT8_SYMMETRIC,
        8_000_000_000,
        &[],
    );
    assert_eq!(
        err_empty_chunks,
        Err(AiWeightAttestationError::EmptyWeightChunks)
    );

    // 8. Empty activations
    let err_act = engine.execute_step2_verify_activation_receipt(&root, &[], proof);
    assert_eq!(err_act, Err(AiWeightAttestationError::EmptyActivations));

    // 9. Empty guard proof
    let err_proof = engine.execute_step2_verify_activation_receipt(&root, &[&act], b"");
    assert_eq!(err_proof, Err(AiWeightAttestationError::EmptyGuardProof));
}
