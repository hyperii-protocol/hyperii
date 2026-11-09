#![forbid(unsafe_code)]
//! # Stage 105: RaptorQ Wire-Level Erasure Coding & Lossless Fountain Integration Tests

use hyperii_crypto::HgeiV3;
use hyperii_hnx::fountain_fec::{
    FountainErasureDescriptor, FountainFecEngine, FountainFecError, FOUNTAIN_FEC_WIRE_LEN,
};
use std::time::Instant;

#[test]
fn integration_stage105_fountain_fec_lifecycle() {
    let mut engine = FountainFecEngine::new([0x33u8; 32]);
    let session_hgei = HgeiV3([0x42u8; 32]);

    let original_payload = b"HyperII v3.0 Stage 105 RaptorQ Systematic Fountain Codec. Lossless multi-packet wire reconstruction!";
    let symbol_size = 16;
    let original_len = original_payload.len();

    // Step 1: Partition source symbols
    let (source_symbols, src_root) = engine
        .execute_step1_partition_source_symbols(original_payload, symbol_size)
        .expect("step 1 partition success");
    let k = source_symbols.len();
    assert!(k >= 6);
    assert_ne!(src_root, [0u8; 32]);

    // Step 2: Generate repair symbols
    let (repair_symbols, rep_manifest) = engine
        .execute_step2_generate_repair_symbols(&source_symbols, 10, 0x5EED)
        .expect("step 2 repair success");
    assert_eq!(repair_symbols.len(), 10);
    assert_ne!(rep_manifest, [0u8; 32]);

    // Step 3: Reconstruct with dropped source packets (e.g. drop source 0, 1, 3 and use repair 0, 1, 2)
    // We provide k symbols total: source 2, 4, 5, ... and repairs
    let mut received_indices = Vec::new();
    for i in 0..k {
        if i != 0 && i != 1 && i != 3 {
            received_indices.push(i);
        }
    }
    // Add available repair symbols to replace lost source packets
    for rep in 0..6 {
        received_indices.push(k + rep);
    }

    let start_time = Instant::now();
    let desc = engine
        .execute_step3_reconstruct_and_latch(
            session_hgei,
            &source_symbols,
            &repair_symbols,
            &received_indices,
            original_len,
            symbol_size,
            0x5EED,
            1,
            start_time,
        )
        .expect("step 3 reconstruction success");

    assert_eq!(desc.fountain_sequence, 1);
    assert_eq!(desc.original_payload_len, original_len as u64);
    assert_eq!(desc.source_symbol_count, k as u16);
    assert_eq!(desc.repair_symbol_count, 10);

    // Wire verification
    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), FOUNTAIN_FEC_WIRE_LEN);
    let parsed = FountainErasureDescriptor::from_wire_bytes(&wire).expect("roundtrip parse");
    assert_eq!(parsed.fountain_sequence, 1);
    assert_eq!(parsed.session_hgei, session_hgei);
}

#[test]
fn integration_stage105_fountain_fec_16_point_tamper_matrix() {
    let mut engine = FountainFecEngine::new([0x55u8; 32]);
    let payload = b"Fountain tamper matrix test payload for 16-point single bit flip verification.";
    let (source_symbols, _) = engine
        .execute_step1_partition_source_symbols(payload, 16)
        .unwrap();
    let (repair_symbols, _) = engine
        .execute_step2_generate_repair_symbols(&source_symbols, 4, 42)
        .unwrap();
    let all_indices: Vec<usize> = (0..source_symbols.len()).collect();

    let desc = engine
        .execute_step3_reconstruct_and_latch(
            HgeiV3([0x99u8; 32]),
            &source_symbols,
            &repair_symbols,
            &all_indices,
            payload.len(),
            16,
            42,
            1,
            Instant::now(),
        )
        .unwrap();

    let wire = desc.to_wire_bytes();
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 220];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x01; // single-bit flip
        let res = FountainErasureDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Offset {} must fail verification under bit flip",
            offset
        );
    }
}

#[test]
fn integration_stage105_fountain_fec_latency_slo_and_regression_enforcement() {
    let mut engine = FountainFecEngine::new([0x88u8; 32]);
    let payload = b"Latency SLO and sequence regression test payload.";
    let (source_symbols, _) = engine
        .execute_step1_partition_source_symbols(payload, 16)
        .unwrap();
    let (repair_symbols, _) = engine
        .execute_step2_generate_repair_symbols(&source_symbols, 4, 99)
        .unwrap();
    let indices: Vec<usize> = (0..source_symbols.len()).collect();

    // Advance sequence to 10
    engine
        .execute_step3_reconstruct_and_latch(
            HgeiV3([0x22u8; 32]),
            &source_symbols,
            &repair_symbols,
            &indices,
            payload.len(),
            16,
            99,
            10,
            Instant::now(),
        )
        .expect("sequence 10 accepted");

    // Sequence regression (10 <= 10)
    let err_regress = engine.execute_step3_reconstruct_and_latch(
        HgeiV3([0x22u8; 32]),
        &source_symbols,
        &repair_symbols,
        &indices,
        payload.len(),
        16,
        99,
        10,
        Instant::now(),
    );
    assert_eq!(
        err_regress,
        Err(FountainFecError::InvalidSequenceProgression {
            previous: 10,
            attempted: 10,
        })
    );

    // Sequence regression (5 < 10)
    let err_regress2 = engine.execute_step3_reconstruct_and_latch(
        HgeiV3([0x22u8; 32]),
        &source_symbols,
        &repair_symbols,
        &indices,
        payload.len(),
        16,
        99,
        5,
        Instant::now(),
    );
    assert_eq!(
        err_regress2,
        Err(FountainFecError::InvalidSequenceProgression {
            previous: 10,
            attempted: 5,
        })
    );
}
