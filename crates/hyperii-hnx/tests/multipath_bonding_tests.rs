#![forbid(unsafe_code)]
//! Integration tests for Stage 114: Active-Active Multipath Dynamic Packet Striping & Interface Bonding Engine
//!
//! Validates:
//! 1. End-to-end 3-step lifecycle execution across multiple bonding sequences and interface combinations.
//! 2. 16-point byte-level tamper matrix and keyed BLAKE3 MAC security.
//! 3. Latency SLO (< 10.0 ms), sequence monotonicity ($S_{i+1} > S_i$), and deficit round-robin reassembly.

use hyperii_crypto::HgeiV3;
use hyperii_hnx::{
    MultipathBondingDescriptor, MultipathBondingEngine, MultipathBondingError,
    FLAG_BONDING_SETTLEMENT_LATCHED, FLAG_INTERFACES_SAMPLED, FLAG_PACKET_STRIPED,
    FLAG_REASSEMBLY_VERIFIED, INTERFACE_100GBE_FIBER, INTERFACE_5G_NR_CELLULAR,
    INTERFACE_LEO_SATELLITE, INTERFACE_WIFI7_WIRELESS, MAX_MULTIPATH_BONDING_LATENCY_NS,
    MULTIPATH_BONDING_MAGIC, MULTIPATH_BONDING_WIRE_LEN,
};
use std::time::Instant;

#[test]
fn integration_stage114_multipath_bonding_lifecycle() {
    let local = HgeiV3([0x31; 32]);
    let remote = HgeiV3([0x32; 32]);
    let mut engine = MultipathBondingEngine::new();

    // -------------------------------------------------------------
    // Sequence 1: 4-Way Striping Across Fiber, Satellite, 5G, Wi-Fi 7
    // -------------------------------------------------------------
    let payload_seq1 =
        b"Decentralized Sovereign Wire Stream Payload with High Throughput Multi-Path Ingress";
    let mask_seq1 = INTERFACE_100GBE_FIBER
        | INTERFACE_LEO_SATELLITE
        | INTERFACE_5G_NR_CELLULAR
        | INTERFACE_WIFI7_WIRELESS;
    let chunk_count_seq1 = 4;
    let rtts_seq1 = vec![350u32, 25_000, 12_000, 2_200];
    let start_seq1 = Instant::now();

    // Step 1: Sample & Partition
    let (root_seq1, chunks_seq1) = engine
        .execute_step1_sample_and_partition(
            local,
            remote,
            payload_seq1,
            mask_seq1,
            chunk_count_seq1,
        )
        .expect("seq 1 step 1 must succeed");
    assert_eq!(chunks_seq1.len(), 4);
    assert_ne!(root_seq1, [0u8; 32]);

    // Step 2: Schedule & Reconstruct
    let (manifest_seq1, reassembled_seq1) = engine
        .execute_step2_schedule_and_reconstruct(&chunks_seq1, &rtts_seq1, mask_seq1)
        .expect("seq 1 step 2 must succeed");
    assert_eq!(reassembled_seq1, payload_seq1);
    assert_ne!(manifest_seq1, [0u8; 32]);

    // Step 3: Advance Sequence & Latch
    let desc_seq1 = engine
        .execute_step3_latch_bonding_state(
            local,
            remote,
            1,
            mask_seq1,
            chunk_count_seq1,
            140_000, // 140 Gbps aggregated
            350,     // 350 us min RTT
            root_seq1,
            manifest_seq1,
            start_seq1,
        )
        .expect("seq 1 step 3 must succeed");

    assert_eq!(desc_seq1.magic, MULTIPATH_BONDING_MAGIC);
    assert_eq!(desc_seq1.version, 1);
    assert_eq!(
        desc_seq1.stage_flags,
        FLAG_INTERFACES_SAMPLED
            | FLAG_PACKET_STRIPED
            | FLAG_REASSEMBLY_VERIFIED
            | FLAG_BONDING_SETTLEMENT_LATCHED
    );
    assert_eq!(desc_seq1.bonding_sequence, 1);
    assert_eq!(desc_seq1.stripe_chunk_count, 4);
    assert_eq!(desc_seq1.aggregated_bandwidth_mbps, 140_000);
    assert_eq!(engine.current_sequence, 1);
    assert_eq!(engine.total_stripes_processed, 1);

    let wire_seq1 = desc_seq1.to_wire_bytes();
    assert_eq!(wire_seq1.len(), MULTIPATH_BONDING_WIRE_LEN);
    let decoded_seq1 =
        MultipathBondingDescriptor::from_wire_bytes(&wire_seq1).expect("wire decode must succeed");
    assert_eq!(decoded_seq1, desc_seq1);

    // -------------------------------------------------------------
    // Sequence 2: 2-Way Striping (Fiber + Satellite Failover)
    // -------------------------------------------------------------
    let payload_seq2 = b"Secondary Failover Ingress Burst across Sub-Orbital Trunk";
    let mask_seq2 = INTERFACE_100GBE_FIBER | INTERFACE_LEO_SATELLITE;
    let chunk_count_seq2 = 2;
    let rtts_seq2 = vec![400u32, 24_500];
    let start_seq2 = Instant::now();

    let (root_seq2, chunks_seq2) = engine
        .execute_step1_sample_and_partition(
            local,
            remote,
            payload_seq2,
            mask_seq2,
            chunk_count_seq2,
        )
        .expect("seq 2 step 1 must succeed");
    assert_eq!(chunks_seq2.len(), 2);

    let (manifest_seq2, reassembled_seq2) = engine
        .execute_step2_schedule_and_reconstruct(&chunks_seq2, &rtts_seq2, mask_seq2)
        .expect("seq 2 step 2 must succeed");
    assert_eq!(reassembled_seq2, payload_seq2);

    let desc_seq2 = engine
        .execute_step3_latch_bonding_state(
            local,
            remote,
            2,
            mask_seq2,
            chunk_count_seq2,
            110_000,
            400,
            root_seq2,
            manifest_seq2,
            start_seq2,
        )
        .expect("seq 2 step 3 must succeed");

    assert_eq!(desc_seq2.bonding_sequence, 2);
    assert_eq!(desc_seq2.stripe_chunk_count, 2);
    assert_eq!(engine.current_sequence, 2);
    assert_eq!(engine.total_stripes_processed, 2);
    assert_ne!(
        desc_seq2.post_bonding_state_root,
        desc_seq1.post_bonding_state_root
    );
}

#[test]
fn integration_stage114_multipath_bonding_16_point_tamper_matrix() {
    let local = HgeiV3([0x41; 32]);
    let remote = HgeiV3([0x42; 32]);
    let mut engine = MultipathBondingEngine::new();

    let payload = b"Cryptographic Integrity Tamper Verification Payload";
    let mask = INTERFACE_100GBE_FIBER | INTERFACE_5G_NR_CELLULAR;
    let chunk_count = 2;
    let rtts = vec![600u32, 8_000];
    let start = Instant::now();

    let (root, chunks) = engine
        .execute_step1_sample_and_partition(local, remote, payload, mask, chunk_count)
        .unwrap();
    let (manifest, _) = engine
        .execute_step2_schedule_and_reconstruct(&chunks, &rtts, mask)
        .unwrap();
    let desc = engine
        .execute_step3_latch_bonding_state(
            local,
            remote,
            1,
            mask,
            chunk_count,
            105_000,
            600,
            root,
            manifest,
            start,
        )
        .unwrap();

    let wire = desc.to_wire_bytes();

    // 16 discrete tamper offsets across header, metrics, HGEIs, roots, and MAC
    let tamper_offsets = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version byte
        5,   // Stage flags
        6,   // Active interface mask
        9,   // Bonding sequence
        13,  // Chunk count
        18,  // Aggregated bandwidth
        25,  // Min path RTT
        30,  // Latency NS
        40,  // Local endpoint HGEI byte
        72,  // Remote endpoint HGEI byte
        110, // Payload Merkle root byte
        140, // Reassembly manifest byte
        170, // Post bonding state root byte
        220, // MAC signature byte
    ];

    assert_eq!(tamper_offsets.len(), 16);

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x7A;
        let res = MultipathBondingDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail cryptographic validation"
        );
    }
}

#[test]
fn integration_stage114_multipath_bonding_latency_slo_and_regression_enforcement() {
    let local = HgeiV3([0x61; 32]);
    let remote = HgeiV3([0x62; 32]);
    let mut engine = MultipathBondingEngine::new();

    let payload = b"High-frequency multi-interface bonding telemetry sweep";
    let mask = INTERFACE_100GBE_FIBER | INTERFACE_WIFI7_WIRELESS;
    let chunk_count = 2;
    let rtts = vec![250u32, 1_800];

    // 1. Latency SLO check
    let start = Instant::now();
    let (root, chunks) = engine
        .execute_step1_sample_and_partition(local, remote, payload, mask, chunk_count)
        .unwrap();
    let (manifest, _) = engine
        .execute_step2_schedule_and_reconstruct(&chunks, &rtts, mask)
        .unwrap();
    let desc = engine
        .execute_step3_latch_bonding_state(
            local,
            remote,
            1,
            mask,
            chunk_count,
            120_000,
            250,
            root,
            manifest,
            start,
        )
        .unwrap();

    assert!(desc.execution_latency_ns < MAX_MULTIPATH_BONDING_LATENCY_NS);

    // 2. Sequence progression regression (attempting same sequence 1)
    let start2 = Instant::now();
    let err_reg = engine.execute_step3_latch_bonding_state(
        local,
        remote,
        1,
        mask,
        chunk_count,
        120_000,
        250,
        root,
        manifest,
        start2,
    );
    assert_eq!(
        err_reg,
        Err(MultipathBondingError::InvalidSequenceProgression {
            previous: 1,
            attempted: 1,
        })
    );

    // 3. Sequence progression rollback (attempting sequence 0)
    let start3 = Instant::now();
    let err_roll = engine.execute_step3_latch_bonding_state(
        local,
        remote,
        0,
        mask,
        chunk_count,
        120_000,
        250,
        root,
        manifest,
        start3,
    );
    assert_eq!(
        err_roll,
        Err(MultipathBondingError::InvalidSequenceProgression {
            previous: 1,
            attempted: 0,
        })
    );

    // 4. Zero active interfaces rejection
    let err_mask =
        engine.execute_step1_sample_and_partition(local, remote, payload, 0, chunk_count);
    assert_eq!(err_mask, Err(MultipathBondingError::NoActiveInterfaces));

    // 5. Empty payload rejection
    let err_empty =
        engine.execute_step1_sample_and_partition(local, remote, b"", mask, chunk_count);
    assert_eq!(err_empty, Err(MultipathBondingError::EmptyPayload));

    // 6. Identical endpoints rejection
    let err_identical =
        engine.execute_step1_sample_and_partition(local, local, payload, mask, chunk_count);
    assert_eq!(
        err_identical,
        Err(MultipathBondingError::IdenticalEndpoints)
    );

    // 7. Invalid chunk count (> 64)
    let err_chunks = engine.execute_step1_sample_and_partition(local, remote, payload, mask, 65);
    assert_eq!(
        err_chunks,
        Err(MultipathBondingError::InvalidChunkCount(65))
    );

    // 8. RTT telemetry count mismatch
    let err_mismatch = engine.execute_step2_schedule_and_reconstruct(&chunks, &[250u32], mask);
    assert_eq!(
        err_mismatch,
        Err(MultipathBondingError::RttTelemetryMismatch {
            chunk_count: 2,
            rtt_count: 1,
        })
    );
}
