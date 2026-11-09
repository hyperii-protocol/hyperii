#![forbid(unsafe_code)]
//! Integration tests for Stage 111: Quantum-Resilient Verifiable Delay Function (VDF) & Timelock Encryption Beacon Engine

use hyperii_crypto::{
    HgeiV3, VerifiableDelayDescriptor, VerifiableDelayEngine, VerifiableDelayError,
    FLAG_DELAY_EVALUATED, FLAG_PROOF_GENERATED, FLAG_SEED_COMMITTED, FLAG_VDF_SETTLEMENT_LATCHED,
    MAX_VERIFIABLE_DELAY_LATENCY_NS, VERIFIABLE_DELAY_MAGIC, VERIFIABLE_DELAY_WIRE_LEN,
};
use std::time::{Duration, Instant};

#[test]
fn integration_stage111_verifiable_delay_lifecycle() {
    let initial_root = [0x41u8; 32];
    let mut engine = VerifiableDelayEngine::new(initial_root);
    assert_eq!(engine.current_epoch, 0);
    assert_eq!(engine.current_state_root, initial_root);

    let evaluator = HgeiV3([0x99u8; 32]);
    let genesis_seed = b"hyperii_stage111_vdf_entropy_seed_2026_val";
    let difficulty = 16u16;
    let iterations = 40u64;
    let epoch = 1u32;
    let timelock_fence = 14_400u64;

    // Step 1: Commit delay seed
    let seed_commitment = engine
        .execute_step1_commit_delay_seed(
            genesis_seed,
            difficulty,
            iterations,
            epoch,
            timelock_fence,
        )
        .expect("step 1 delay commit must succeed");
    assert_ne!(seed_commitment, [0u8; 32]);

    // Step 2: Evaluate sequential delay proof
    let (vdf_output, vdf_proof) = engine
        .execute_step2_evaluate_delay_proof(&seed_commitment, difficulty, iterations)
        .expect("step 2 vdf evaluate must succeed");
    assert_ne!(vdf_output, [0u8; 32]);
    assert_ne!(vdf_proof, [0u8; 32]);

    // Step 3: Verify and latch
    let start_time = Instant::now();
    let desc = engine
        .execute_step3_verify_and_latch(
            evaluator,
            seed_commitment,
            vdf_output,
            vdf_proof,
            difficulty,
            iterations,
            epoch,
            timelock_fence,
            start_time,
        )
        .expect("step 3 latch must succeed");

    assert_eq!(desc.magic, VERIFIABLE_DELAY_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_SEED_COMMITTED
            | FLAG_DELAY_EVALUATED
            | FLAG_PROOF_GENERATED
            | FLAG_VDF_SETTLEMENT_LATCHED
    );
    assert_eq!(desc.delay_difficulty, difficulty);
    assert_eq!(desc.delay_epoch, epoch);
    assert_eq!(desc.iteration_count, iterations);
    assert_eq!(desc.timelock_expiry_fence, timelock_fence);
    assert_eq!(desc.evaluator_hgei, evaluator);
    assert_eq!(desc.seed_commitment, seed_commitment);
    assert_eq!(desc.vdf_output, vdf_output);
    assert_eq!(desc.vdf_proof, vdf_proof);
    assert_ne!(desc.post_delay_state_root, [0u8; 32]);
    assert_eq!(engine.current_epoch, epoch);
    assert_eq!(engine.current_state_root, desc.post_delay_state_root);

    // Wire roundtrip
    let wire_bytes = desc.to_wire_bytes();
    assert_eq!(wire_bytes.len(), VERIFIABLE_DELAY_WIRE_LEN);
    let parsed = VerifiableDelayDescriptor::from_wire_bytes(&wire_bytes).expect("wire parse ok");
    assert_eq!(parsed, desc);

    // Continuous epoch progression (epoch 2)
    let seed_2 = b"hyperii_stage111_vdf_entropy_seed_epoch_2";
    let commit_2 = engine
        .execute_step1_commit_delay_seed(seed_2, difficulty, iterations, 2, timelock_fence)
        .expect("step 1 epoch 2 ok");
    let (out_2, proof_2) = engine
        .execute_step2_evaluate_delay_proof(&commit_2, difficulty, iterations)
        .expect("step 2 epoch 2 ok");
    let desc_2 = engine
        .execute_step3_verify_and_latch(
            evaluator,
            commit_2,
            out_2,
            proof_2,
            difficulty,
            iterations,
            2,
            timelock_fence,
            Instant::now(),
        )
        .expect("step 3 epoch 2 ok");

    assert_eq!(desc_2.delay_epoch, 2);
    assert_eq!(engine.current_epoch, 2);
    assert_ne!(desc_2.post_delay_state_root, desc.post_delay_state_root);
}

#[test]
fn integration_stage111_verifiable_delay_16_point_tamper_matrix() {
    let evaluator = HgeiV3([0x45u8; 32]);
    let mut engine = VerifiableDelayEngine::new([0x77u8; 32]);

    let seed = b"tamper_matrix_seed_input";
    let commit = engine
        .execute_step1_commit_delay_seed(seed, 8, 20, 1, 3600)
        .unwrap();
    let (out, proof) = engine
        .execute_step2_evaluate_delay_proof(&commit, 8, 20)
        .unwrap();
    let desc = engine
        .execute_step3_verify_and_latch(
            evaluator,
            commit,
            out,
            proof,
            8,
            20,
            1,
            3600,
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
        7,   // Difficulty byte
        11,  // Epoch byte
        19,  // Iteration count byte
        27,  // Timelock fence byte
        35,  // Execution latency byte
        50,  // Evaluator HGEI byte
        80,  // Seed commitment byte
        115, // VDF output byte
        145, // VDF proof byte
        180, // State root byte
        205, // Reserved byte
        235, // MAC byte
    ];

    for &idx in &test_indices {
        let mut corrupted = canonical_wire;
        corrupted[idx] ^= 0x01; // single-bit flip
        let res = VerifiableDelayDescriptor::from_wire_bytes(&corrupted);
        assert!(
            res.is_err(),
            "Corrupted byte at index {idx} must be rejected by cryptographic validation"
        );
    }
}

#[test]
fn integration_stage111_verifiable_delay_latency_slo_and_regression_enforcement() {
    let evaluator = HgeiV3([0x66u8; 32]);
    let mut engine = VerifiableDelayEngine::new([0x22u8; 32]);

    // 1. Zero seed
    let err_seed = engine.execute_step1_commit_delay_seed(&[], 8, 20, 1, 3600);
    assert_eq!(err_seed, Err(VerifiableDelayError::ZeroSeed));

    // 2. Zero difficulty
    let err_diff = engine.execute_step1_commit_delay_seed(b"seed", 0, 20, 1, 3600);
    assert_eq!(err_diff, Err(VerifiableDelayError::ZeroDifficulty));

    // 3. Zero iterations
    let err_iter = engine.execute_step1_commit_delay_seed(b"seed", 8, 0, 1, 3600);
    assert_eq!(err_iter, Err(VerifiableDelayError::ZeroIterations));

    // 4. Zero timelock
    let err_tl = engine.execute_step1_commit_delay_seed(b"seed", 8, 20, 1, 0);
    assert_eq!(err_tl, Err(VerifiableDelayError::ZeroTimelockFence));

    let commit = engine
        .execute_step1_commit_delay_seed(b"seed_val", 8, 20, 1, 3600)
        .unwrap();
    let (out, proof) = engine
        .execute_step2_evaluate_delay_proof(&commit, 8, 20)
        .unwrap();

    // 5. Forged proof
    let mut bad_proof = proof;
    bad_proof[15] ^= 0xAA;
    let err_proof = engine.execute_step3_verify_and_latch(
        evaluator,
        commit,
        out,
        bad_proof,
        8,
        20,
        1,
        3600,
        Instant::now(),
    );
    assert_eq!(
        err_proof,
        Err(VerifiableDelayError::ProofVerificationFailed)
    );

    // 6. Valid execution for epoch 1
    let _desc = engine
        .execute_step3_verify_and_latch(
            evaluator,
            commit,
            out,
            proof,
            8,
            20,
            1,
            3600,
            Instant::now(),
        )
        .unwrap();

    // 7. Monotonic epoch regression (attempting epoch 1 again)
    let err_epoch = engine.execute_step3_verify_and_latch(
        evaluator,
        commit,
        out,
        proof,
        8,
        20,
        1,
        3600,
        Instant::now(),
    );
    assert_eq!(
        err_epoch,
        Err(VerifiableDelayError::InvalidEpochProgression {
            previous: 1,
            attempted: 1,
        })
    );

    // 8. Latency SLO exceeded
    let simulated_past_start = Instant::now() - Duration::from_millis(15);
    let err_slo = engine.execute_step3_verify_and_latch(
        evaluator,
        commit,
        out,
        proof,
        8,
        20,
        2,
        3600,
        simulated_past_start,
    );
    match err_slo {
        Err(VerifiableDelayError::LatencySloExceeded { elapsed_ns, max_ns }) => {
            assert!(elapsed_ns >= 15_000_000);
            assert_eq!(max_ns, MAX_VERIFIABLE_DELAY_LATENCY_NS);
        }
        other => panic!("Expected LatencySloExceeded, got {other:?}"),
    }

    // 9. Buffer underflow
    let short_buf = [0u8; 180];
    let err_buf = VerifiableDelayDescriptor::from_wire_bytes(&short_buf);
    assert_eq!(
        err_buf,
        Err(VerifiableDelayError::BufferUnderflow {
            required: 240,
            actual: 180,
        })
    );
}
