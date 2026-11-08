#![forbid(unsafe_code)]
//! # Stage 92 Integration Tests: Oblivious Private Information Retrieval (PIR) & Homomorphic Vector Search
//!
//! Master Specification Chapter 4, 10, 16, 76; Table 11.4;
//! `CONF-074`, `ADR-014`, `ADR-315`, `ADR-330`, `ADR-339`, `ADR-354`.

use hyperii_crypto::oblivious_pir::{
    ObliviousPirDescriptor, ObliviousPirEngine, ObliviousPirError, FLAG_ALL_COMPLETED,
    MAX_PIR_LATENCY_NS, OBLIVIOUS_PIR_MAGIC, OBLIVIOUS_PIR_WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage92_oblivious_pir_wire_codec_and_tamper_matrix() {
    let mac_key = [0x54u8; 32];
    let querier = HgeiV3([0x31u8; 32]);
    let provider = HgeiV3([0x41u8; 32]);
    let query_uuid = [0x51u8; 16];
    let db_manifest = [0x61u8; 32];

    let engine = ObliviousPirEngine::new();
    let query_vector = vec![0x1Au8; 128];
    let database_vectors = vec![0x2Bu8; 512]; // 4 database vectors of 128 bytes

    let desc = engine
        .run_full_oblivious_pir(
            20,
            21,
            querier,
            provider,
            query_uuid,
            &query_vector,
            &database_vectors,
            db_manifest,
            128,
            16,
            2_750_000, // 2.75 ms < 10.0 ms SLO
            &mac_key,
        )
        .expect("Full oblivious PIR walkthrough should succeed");

    let wire = desc.encode();
    assert_eq!(wire.len(), OBLIVIOUS_PIR_WIRE_LEN);
    assert_eq!(&wire[0..4], &OBLIVIOUS_PIR_MAGIC);
    assert_eq!(desc.magic, OBLIVIOUS_PIR_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert_eq!(desc.vector_dimension, 128);
    assert_eq!(desc.pir_sequence_number, 21);

    let decoded =
        ObliviousPirDescriptor::decode(&wire).expect("Descriptor decoding should succeed");
    assert_eq!(desc, decoded);
    assert!(decoded.verify_mac(&mac_key).is_ok());

    // 16-point tamper rejection matrix
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 220];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        if let Ok(t_desc) = ObliviousPirDescriptor::decode(&tampered) {
            assert!(
                t_desc.verify_mac(&mac_key).is_err(),
                "Tampered descriptor at offset {offset} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage92_homomorphic_vector_similarity_and_retrieval() {
    let engine = ObliviousPirEngine::new();
    let mac_key = [0x65u8; 32];
    let querier = HgeiV3([0x55u8; 32]);
    let provider = HgeiV3([0x66u8; 32]);
    let query_uuid = [0x77u8; 16];
    let db_manifest = [0x88u8; 32];

    // High-dimensional vector: 256 bytes (dimension = 256)
    let query_vector = vec![0x33u8; 256];
    // Database: 8 vectors of 256 bytes = 2048 bytes
    let mut db_vectors = vec![0u8; 2048];
    for (i, b) in db_vectors.iter_mut().enumerate() {
        *b = ((i * 31) % 251) as u8;
    }

    let desc = engine
        .run_full_oblivious_pir(
            100,
            101,
            querier,
            provider,
            query_uuid,
            &query_vector,
            &db_vectors,
            db_manifest,
            256,
            20,        // 20 bits noise <= 32
            3_450_000, // 3.45 ms < 10.0 ms SLO
            &mac_key,
        )
        .expect("High-dimensional homomorphic vector search should succeed");

    assert_eq!(desc.vector_dimension, 256);
    assert_eq!(desc.pir_sequence_number, 101);
    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert!(desc.verify_mac(&mac_key).is_ok());

    // Direct step 1 verification
    let (query_commitment, masked) = engine
        .execute_step1_blinded_query_vector_encryption(&query_vector, 256)
        .expect("Query encryption should succeed");
    assert_eq!(desc.blinded_query_commitment, query_commitment);
    assert_eq!(masked.len(), 256);

    // Direct step 2 verification
    let result_comm = engine
        .execute_step2_homomorphic_vector_dot_product(&query_commitment, &db_vectors, 256)
        .expect("Homomorphic dot-product should succeed");
    assert_eq!(desc.homomorphic_result_commitment, result_comm);

    // Direct step 3 verification
    let noise_ok = engine
        .execute_step3_oblivious_response_synthesis(&result_comm, 20)
        .expect("Noise bound verification should succeed");
    assert!(noise_ok);
}

#[test]
fn integration_stage92_noise_exhaustion_and_slo_enforcement() {
    let engine = ObliviousPirEngine::new();
    let mac_key = [0x76u8; 32];
    let querier = HgeiV3([0x77u8; 32]);
    let provider = HgeiV3([0x88u8; 32]);
    let query_uuid = [0x99u8; 16];
    let db_manifest = [0xAAu8; 32];
    let query_vector = vec![0x11u8; 64];
    let db_vectors = vec![0x22u8; 128];

    // 1. Non-monotonic sequence progression rejected
    let res_seq = engine.run_full_oblivious_pir(
        100,
        99, // 99 < 100
        querier,
        provider,
        query_uuid,
        &query_vector,
        &db_vectors,
        db_manifest,
        64,
        15,
        2_500_000,
        &mac_key,
    );
    assert!(matches!(
        res_seq,
        Err(ObliviousPirError::InvalidSequenceProgression {
            previous: 100,
            attempted: 99
        })
    ));

    // 2. Homomorphic noise budget overflow rejected (> 32 bits)
    let res_noise = engine.run_full_oblivious_pir(
        100,
        101,
        querier,
        provider,
        query_uuid,
        &query_vector,
        &db_vectors,
        db_manifest,
        64,
        36, // 36 > 32
        2_500_000,
        &mac_key,
    );
    assert!(matches!(
        res_noise,
        Err(ObliviousPirError::NoiseBudgetExhausted {
            bits: 36,
            max_allowed: 32
        })
    ));

    // 3. Invalid vector dimension (not multiple of 64)
    let res_dim = engine.execute_step1_blinded_query_vector_encryption(&query_vector, 77);
    assert_eq!(
        res_dim,
        Err(ObliviousPirError::InvalidVectorDimension { dimension: 77 })
    );

    // 4. Latency SLO violation rejected (> 10.0 ms)
    let res_slo = engine.run_full_oblivious_pir(
        100,
        101,
        querier,
        provider,
        query_uuid,
        &query_vector,
        &db_vectors,
        db_manifest,
        64,
        15,
        12_000_000, // 12.0 ms > 10.0 ms SLO
        &mac_key,
    );
    assert_eq!(
        res_slo,
        Err(ObliviousPirError::PirLatencySloViolated {
            latency_ns: 12_000_000,
            max_ns: MAX_PIR_LATENCY_NS,
        })
    );
}
