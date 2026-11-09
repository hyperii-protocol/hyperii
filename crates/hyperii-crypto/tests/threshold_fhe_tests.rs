#![forbid(unsafe_code)]
//! Integration tests for Stage 119: Post-Quantum Distributed Threshold FHE Decryption & Verifiable Key Generation Engine

use hyperii_crypto::threshold_fhe::{
    PartialDecryptionShareEntry, ParticipantKeyShareEntry, ThresholdFheDescriptor,
    ThresholdFheEngine, ThresholdFheError, MAX_THRESHOLD_FHE_LATENCY_NS, SCHEME_THRESHOLD_BFV,
    THRESHOLD_FHE_MAGIC, THRESHOLD_FHE_WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

fn sample_key_shares(count: usize) -> Vec<ParticipantKeyShareEntry> {
    (0..count)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0] = 0xAA;
            h[1] = i as u8;
            ParticipantKeyShareEntry {
                participant_id: (i + 1) as u32,
                participant_hgei: HgeiV3(h),
                public_commitment: [(i as u8).wrapping_add(0x30); 32],
            }
        })
        .collect()
}

fn sample_partial_shares(count: usize) -> Vec<PartialDecryptionShareEntry> {
    (0..count)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0] = 0xBB;
            h[1] = i as u8;
            PartialDecryptionShareEntry {
                participant_id: (i + 1) as u32,
                participant_hgei: HgeiV3(h),
                partial_decryption_vector: [(i as u8).wrapping_add(0x40); 32],
                zero_knowledge_proof: [(i as u8).wrapping_add(0x50); 32],
            }
        })
        .collect()
}

#[test]
fn integration_stage119_threshold_fhe_lifecycle() {
    let coordinator = HgeiV3([0x10; 32]);
    let committee = HgeiV3([0x20; 32]);
    let initial_root = [0x55; 32];

    let mut engine = ThresholdFheEngine::new(coordinator, committee, initial_root).unwrap();

    // Step 1: Distribute key shares
    let key_shares = sample_key_shares(6);
    let key_root = engine
        .execute_step1_distribute_key_shares(SCHEME_THRESHOLD_BFV, &key_shares, 4)
        .expect("Step 1 distribute key shares must succeed");

    // Step 2: Submit 4 partial decryption shares
    let partial_shares = sample_partial_shares(4);
    let ciphertext_digest = [0x77; 32];
    let partial_digest = engine
        .execute_step2_submit_partial_decryptions(&ciphertext_digest, &partial_shares, 4)
        .expect("Step 2 partial decryptions must succeed");

    // Step 3: Reconstruct plaintext and latch epoch 1
    let payload = b"STAGE119_POST_QUANTUM_LATTICE_THRESHOLD_RECONSTRUCTED_STATE";
    let desc1 = engine
        .execute_step3_reconstruct_and_latch(
            1,
            SCHEME_THRESHOLD_BFV,
            4,
            4,
            key_root,
            partial_digest,
            128,
            payload,
        )
        .expect("Step 3 reconstruct and latch must succeed");

    assert_eq!(desc1.magic, THRESHOLD_FHE_MAGIC);
    assert_eq!(desc1.fhe_scheme_type, SCHEME_THRESHOLD_BFV);
    assert_eq!(desc1.threshold_epoch, 1);
    assert_eq!(desc1.threshold_quorum_required, 4);
    assert_eq!(desc1.participating_shares_count, 4);
    assert!(desc1.execution_latency_ns <= MAX_THRESHOLD_FHE_LATENCY_NS);
    assert!(desc1.verify_mac().is_ok());

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), THRESHOLD_FHE_WIRE_LEN);
    let decoded1 = ThresholdFheDescriptor::from_wire_bytes(&wire1)
        .expect("Canonical wire decode must succeed");
    assert_eq!(desc1, decoded1);

    // Continuous monotonic progression: epoch 2
    let desc2 = engine
        .execute_step3_reconstruct_and_latch(
            2,
            SCHEME_THRESHOLD_BFV,
            4,
            4,
            key_root,
            partial_digest,
            128,
            payload,
        )
        .expect("Epoch 2 latch must succeed");
    assert_eq!(desc2.threshold_epoch, 2);
    assert_ne!(
        desc1.reconstructed_plaintext_state_root,
        desc2.reconstructed_plaintext_state_root
    );
    assert!(desc2.verify_mac().is_ok());
}

#[test]
fn integration_stage119_threshold_fhe_16_point_tamper_matrix() {
    let coordinator = HgeiV3([0x31; 32]);
    let committee = HgeiV3([0x32; 32]);
    let mut engine = ThresholdFheEngine::new(coordinator, committee, [0x01; 32]).unwrap();

    let key_shares = sample_key_shares(5);
    let key_root = engine
        .execute_step1_distribute_key_shares(SCHEME_THRESHOLD_BFV, &key_shares, 3)
        .unwrap();
    let partial_shares = sample_partial_shares(3);
    let cipher_digest = [0x88; 32];
    let partial_digest = engine
        .execute_step2_submit_partial_decryptions(&cipher_digest, &partial_shares, 3)
        .unwrap();

    let payload = b"TAMPER_TEST_PLAINTEXT_PAYLOAD";
    let desc = engine
        .execute_step3_reconstruct_and_latch(
            1,
            SCHEME_THRESHOLD_BFV,
            3,
            3,
            key_root,
            partial_digest,
            96,
            payload,
        )
        .unwrap();
    let valid_wire = desc.to_wire_bytes();

    let tamper_offsets = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        6,   // fhe_scheme_type
        8,   // threshold_epoch
        12,  // threshold_quorum_required
        16,  // participating_shares_count
        20,  // ciphertext_noise_budget_bits
        28,  // execution_latency_ns
        36,  // coordinator HGEI
        68,  // committee HGEI
        100, // key_commitment_merkle_root
        132, // partial_decryptions_digest
        164, // reconstructed_plaintext_state_root
        196, // reserved byte
        208, // MAC byte 0
        239, // MAC byte 31
    ];

    for &offset in &tamper_offsets {
        let mut tampered = valid_wire;
        tampered[offset] ^= 0x7E;
        let res = ThresholdFheDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage119_threshold_fhe_latency_slo_and_regression_enforcement() {
    let coordinator = HgeiV3([0x41; 32]);
    let committee = HgeiV3([0x42; 32]);
    let mut engine = ThresholdFheEngine::new(coordinator, committee, [0xAA; 32]).unwrap();

    let key_shares = sample_key_shares(4);
    let key_root = engine
        .execute_step1_distribute_key_shares(SCHEME_THRESHOLD_BFV, &key_shares, 3)
        .unwrap();
    let partial_shares = sample_partial_shares(3);
    let cipher_digest = [0x99; 32];
    let partial_digest = engine
        .execute_step2_submit_partial_decryptions(&cipher_digest, &partial_shares, 3)
        .unwrap();

    // Valid epoch 10 latch
    let desc = engine
        .execute_step3_reconstruct_and_latch(
            10,
            SCHEME_THRESHOLD_BFV,
            3,
            3,
            key_root,
            partial_digest,
            64,
            b"DATA",
        )
        .unwrap();
    assert!(desc.execution_latency_ns <= MAX_THRESHOLD_FHE_LATENCY_NS);

    // Reject equal epoch regression
    let err_equal = engine.execute_step3_reconstruct_and_latch(
        10,
        SCHEME_THRESHOLD_BFV,
        3,
        3,
        key_root,
        partial_digest,
        64,
        b"DATA",
    );
    assert!(matches!(
        err_equal,
        Err(ThresholdFheError::InvalidEpochProgression { .. })
    ));

    // Reject earlier epoch regression
    let err_earlier = engine.execute_step3_reconstruct_and_latch(
        9,
        SCHEME_THRESHOLD_BFV,
        3,
        3,
        key_root,
        partial_digest,
        64,
        b"DATA",
    );
    assert!(matches!(
        err_earlier,
        Err(ThresholdFheError::InvalidEpochProgression { .. })
    ));

    // Reject insufficient participating shares (< threshold 3)
    let err_quorum = engine.execute_step3_reconstruct_and_latch(
        11,
        SCHEME_THRESHOLD_BFV,
        3,
        2,
        key_root,
        partial_digest,
        64,
        b"DATA",
    );
    assert!(matches!(
        err_quorum,
        Err(ThresholdFheError::InsufficientQuorum { .. })
    ));
}
