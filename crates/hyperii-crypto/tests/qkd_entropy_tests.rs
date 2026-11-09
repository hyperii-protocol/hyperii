#![forbid(unsafe_code)]
//! Integration tests for Stage 113: Quantum Key Distribution (QKD) Hardware Interlock & Entropy Ingestion Engine
//!
//! Validates:
//! 1. End-to-end 3-step lifecycle execution across multiple epochs and protocols.
//! 2. 16-point byte-level tamper matrix and keyed BLAKE3 MAC security.
//! 3. Latency SLO (< 10.0 ms), sequence monotonicity ($E_{i+1} > E_i$), and Shor-Preskill QBER thresholds.

use hyperii_crypto::{
    HgeiV3, QkdEntropyDescriptor, QkdEntropyEngine, QkdEntropyError, FLAG_CONDITIONING_EXTRACTED,
    FLAG_ENTROPY_INGESTED, FLAG_KEY_DERIVED, FLAG_QKD_SETTLEMENT_LATCHED,
    MAX_QKD_ENTROPY_LATENCY_NS, MAX_TOLERABLE_QBER_PPB, PROTOCOL_BB84, PROTOCOL_DECOY_STATE,
    PROTOCOL_E91, PROTOCOL_HSM_QUANTUM_RNG, QKD_ENTROPY_MAGIC, QKD_ENTROPY_WIRE_LEN,
};
use std::time::Instant;

#[test]
fn integration_stage113_qkd_entropy_lifecycle() {
    let station_alice = HgeiV3([0xAA; 32]);
    let mut engine = QkdEntropyEngine::new();

    // -------------------------------------------------------------
    // Epoch 1: Ingest BB84 Quantum Entropy
    // -------------------------------------------------------------
    let raw_entropy_ep1 = vec![0x1Au8; 128]; // 1024 raw quantum bits
    let qber_ep1 = 32_000_000; // 3.2% QBER
    let salt_ep1 = [0x44u8; 32];
    let start_ep1 = Instant::now();

    // Step 1: Ingest & Condition
    let digest_ep1 = engine
        .execute_step1_ingest_raw_entropy(station_alice, PROTOCOL_BB84, &raw_entropy_ep1, qber_ep1)
        .expect("epoch 1 step 1 must succeed");
    assert_ne!(digest_ep1, [0u8; 32]);

    // Step 2: Extract Conditioned Key Commitment
    let key_ep1 = engine
        .execute_step2_extract_conditioned_key(&digest_ep1, &salt_ep1)
        .expect("epoch 1 step 2 must succeed");
    assert_ne!(key_ep1, [0u8; 32]);

    // Step 3: Advance Epoch & Latch
    let desc_ep1 = engine
        .execute_step3_advance_epoch_and_latch(
            station_alice,
            PROTOCOL_BB84,
            1024,
            qber_ep1,
            1,
            digest_ep1,
            key_ep1,
            start_ep1,
        )
        .expect("epoch 1 step 3 must succeed");

    assert_eq!(desc_ep1.magic, QKD_ENTROPY_MAGIC);
    assert_eq!(desc_ep1.version, 1);
    assert_eq!(
        desc_ep1.stage_flags,
        FLAG_ENTROPY_INGESTED
            | FLAG_CONDITIONING_EXTRACTED
            | FLAG_KEY_DERIVED
            | FLAG_QKD_SETTLEMENT_LATCHED
    );
    assert_eq!(desc_ep1.entropy_epoch, 1);
    assert_eq!(desc_ep1.qkd_protocol_type, PROTOCOL_BB84);
    assert_eq!(desc_ep1.raw_entropy_bits, 1024);
    assert_eq!(engine.current_epoch, 1);
    assert_eq!(engine.total_entropy_bits_ingested, 1024);

    let wire_ep1 = desc_ep1.to_wire_bytes();
    assert_eq!(wire_ep1.len(), QKD_ENTROPY_WIRE_LEN);
    let decoded_ep1 =
        QkdEntropyDescriptor::from_wire_bytes(&wire_ep1).expect("wire decode must succeed");
    assert_eq!(decoded_ep1, desc_ep1);

    // -------------------------------------------------------------
    // Epoch 2: Ingest E91 Entanglement-based Entropy
    // -------------------------------------------------------------
    let raw_entropy_ep2 = vec![0x2Bu8; 256]; // 2048 raw quantum bits
    let qber_ep2 = 41_000_000; // 4.1% QBER
    let salt_ep2 = [0x88u8; 32];
    let start_ep2 = Instant::now();

    let digest_ep2 = engine
        .execute_step1_ingest_raw_entropy(station_alice, PROTOCOL_E91, &raw_entropy_ep2, qber_ep2)
        .expect("epoch 2 step 1 must succeed");
    assert_ne!(digest_ep2, digest_ep1);

    let key_ep2 = engine
        .execute_step2_extract_conditioned_key(&digest_ep2, &salt_ep2)
        .expect("epoch 2 step 2 must succeed");
    assert_ne!(key_ep2, key_ep1);

    let desc_ep2 = engine
        .execute_step3_advance_epoch_and_latch(
            station_alice,
            PROTOCOL_E91,
            2048,
            qber_ep2,
            2,
            digest_ep2,
            key_ep2,
            start_ep2,
        )
        .expect("epoch 2 step 3 must succeed");

    assert_eq!(desc_ep2.entropy_epoch, 2);
    assert_eq!(desc_ep2.qkd_protocol_type, PROTOCOL_E91);
    assert_eq!(desc_ep2.raw_entropy_bits, 2048);
    assert_eq!(engine.current_epoch, 2);
    assert_eq!(engine.total_entropy_bits_ingested, 3072);
    assert_ne!(
        desc_ep2.post_entropy_state_root,
        desc_ep1.post_entropy_state_root
    );
}

#[test]
fn integration_stage113_qkd_entropy_16_point_tamper_matrix() {
    let station = HgeiV3([0x5A; 32]);
    let mut engine = QkdEntropyEngine::new();

    let raw = [0x33u8; 64];
    let qber = 20_000_000;
    let salt = [0x99u8; 32];
    let start = Instant::now();

    let digest = engine
        .execute_step1_ingest_raw_entropy(station, PROTOCOL_DECOY_STATE, &raw, qber)
        .unwrap();
    let key = engine
        .execute_step2_extract_conditioned_key(&digest, &salt)
        .unwrap();
    let desc = engine
        .execute_step3_advance_epoch_and_latch(
            station,
            PROTOCOL_DECOY_STATE,
            512,
            qber,
            1,
            digest,
            key,
            start,
        )
        .unwrap();

    let wire = desc.to_wire_bytes();

    // 16 discrete tamper offsets across header, payload, digests, and MAC
    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Stage flags
        7,   // Protocol byte
        10,  // Epoch byte
        15,  // QBER byte
        22,  // Raw bits byte
        30,  // Latency byte
        45,  // Station HGEI byte
        75,  // Seed digest byte
        110, // Key commitment byte
        140, // Post state root byte
        170, // Reserved area
        200, // MAC byte 8
        223, // MAC final byte
    ];

    assert_eq!(tamper_offsets.len(), 16);

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xFF;
        let res = QkdEntropyDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail cryptographic validation"
        );
    }
}

#[test]
fn integration_stage113_qkd_entropy_latency_slo_and_regression_enforcement() {
    let station = HgeiV3([0x77; 32]);
    let mut engine = QkdEntropyEngine::new();

    let raw = [0xEEu8; 64];
    let qber = 50_000_000; // 5.0%
    let salt = [0x12u8; 32];

    // 1. Ingestion latency check
    let start = Instant::now();
    let digest = engine
        .execute_step1_ingest_raw_entropy(station, PROTOCOL_HSM_QUANTUM_RNG, &raw, qber)
        .unwrap();
    let key = engine
        .execute_step2_extract_conditioned_key(&digest, &salt)
        .unwrap();
    let desc = engine
        .execute_step3_advance_epoch_and_latch(
            station,
            PROTOCOL_HSM_QUANTUM_RNG,
            512,
            qber,
            1,
            digest,
            key,
            start,
        )
        .unwrap();

    assert!(desc.execution_latency_ns < MAX_QKD_ENTROPY_LATENCY_NS);

    // 2. Epoch sequence regression (attempting same epoch 1)
    let start2 = Instant::now();
    let err_reg = engine.execute_step3_advance_epoch_and_latch(
        station,
        PROTOCOL_HSM_QUANTUM_RNG,
        512,
        qber,
        1,
        digest,
        key,
        start2,
    );
    assert_eq!(
        err_reg,
        Err(QkdEntropyError::InvalidEpochProgression {
            previous: 1,
            attempted: 1,
        })
    );

    // 3. Epoch sequence rollback (attempting epoch 0)
    let start3 = Instant::now();
    let err_roll = engine.execute_step3_advance_epoch_and_latch(
        station,
        PROTOCOL_HSM_QUANTUM_RNG,
        512,
        qber,
        0,
        digest,
        key,
        start3,
    );
    assert_eq!(
        err_roll,
        Err(QkdEntropyError::InvalidEpochProgression {
            previous: 1,
            attempted: 0,
        })
    );

    // 4. Excessive QBER rejection (> 110_000_000 ppb)
    let excessive_qber = 110_000_001;
    let err_qber = engine.execute_step1_ingest_raw_entropy(
        station,
        PROTOCOL_HSM_QUANTUM_RNG,
        &raw,
        excessive_qber,
    );
    assert_eq!(
        err_qber,
        Err(QkdEntropyError::ExcessiveQuantumBitErrorRate {
            qber_ppb: excessive_qber,
            max_ppb: MAX_TOLERABLE_QBER_PPB,
        })
    );

    // 5. Unsupported protocol ID
    let err_proto = engine.execute_step1_ingest_raw_entropy(station, 99, &raw, qber);
    assert_eq!(err_proto, Err(QkdEntropyError::UnsupportedProtocol(99)));

    // 6. Insufficient raw entropy
    let short_raw = [0x55u8; 10];
    let err_short = engine.execute_step1_ingest_raw_entropy(
        station,
        PROTOCOL_HSM_QUANTUM_RNG,
        &short_raw,
        qber,
    );
    assert_eq!(
        err_short,
        Err(QkdEntropyError::InsufficientRawEntropy {
            required_bytes: 32,
            actual_bytes: 10,
        })
    );

    // 7. Zero session salt
    let err_salt = engine.execute_step2_extract_conditioned_key(&digest, &[0u8; 32]);
    assert_eq!(err_salt, Err(QkdEntropyError::ZeroSessionSalt));
}
