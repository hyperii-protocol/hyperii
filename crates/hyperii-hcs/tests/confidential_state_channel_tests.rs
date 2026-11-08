#![forbid(unsafe_code)]
//! # Stage 94 Integration Tests: Confidential State Channels & Asynchronous ZK Settlement
//!
//! Master Specification Chapter 3, 11, 14, 78; Table 11.4;
//! `CONF-076`, `ADR-008`, `ADR-014`, `ADR-310`, `ADR-318`, `ADR-331`, `ADR-356`.

use hyperii_crypto::HgeiV3;
use hyperii_hcs::confidential_state_channel::{
    ConfidentialChannelDescriptor, ConfidentialChannelError, ConfidentialStateChannelEngine,
    CONFIDENTIAL_CHANNEL_MAGIC, CONFIDENTIAL_CHANNEL_WIRE_LEN, FLAG_ALL_COMPLETED,
    MAX_CHANNEL_LATENCY_NS,
};

#[test]
fn integration_stage94_confidential_channel_wire_codec_and_tamper_matrix() {
    let mac_key = [0x61u8; 32];
    let party_a = HgeiV3([0x13u8; 32]);
    let party_b = HgeiV3([0x23u8; 32]);
    let blinding = [0x33u8; 32];
    let session_uuid = [0x43u8; 16];

    let engine = ConfidentialStateChannelEngine::new();
    let desc = engine
        .run_full_confidential_channel(
            20,
            21,
            party_a,
            party_b,
            2_000_000,
            1_000_000,
            500_000, // 500k transfer from A to B
            blinding,
            7200,
            session_uuid,
            2_150_000, // 2.15 ms < 8.0 ms SLO
            &mac_key,
        )
        .expect("Full confidential channel walkthrough should succeed");

    let wire = desc.encode();
    assert_eq!(wire.len(), CONFIDENTIAL_CHANNEL_WIRE_LEN);
    assert_eq!(&wire[0..4], &CONFIDENTIAL_CHANNEL_MAGIC);
    assert_eq!(desc.magic, CONFIDENTIAL_CHANNEL_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert_eq!(desc.channel_turn_sequence, 21);
    assert_eq!(desc.channel_participant_count, 2);
    assert_eq!(desc.dispute_timeout_seconds, 7200);

    let decoded =
        ConfidentialChannelDescriptor::decode(&wire).expect("Descriptor decoding should succeed");
    assert_eq!(desc, decoded);
    assert!(decoded.verify_mac(&mac_key).is_ok());

    // 16-point tamper rejection matrix
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 10, 12, 16, 24, 32, 64, 96, 128, 160, 200];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x66;
        if let Ok(t_desc) = ConfidentialChannelDescriptor::decode(&tampered) {
            assert!(
                t_desc.verify_mac(&mac_key).is_err(),
                "Tampered descriptor at byte offset {offset} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage94_homomorphic_balance_conservation_and_zk_proof() {
    let party_a = HgeiV3([0x15u8; 32]);
    let party_b = HgeiV3([0x25u8; 32]);
    let blinding = [0x55u8; 32];
    let engine = ConfidentialStateChannelEngine::new();

    // Step 1: Channel allocation
    let (init_a, init_b) = engine
        .execute_step1_channel_allocation(party_a, party_b, 10_000_000, 5_000_000, &blinding)
        .expect("Initial allocation");
    assert_ne!(init_a, [0u8; 32]);
    assert_ne!(init_b, [0u8; 32]);

    // Step 2: Forward transfer A -> B (3,000,000)
    let (mid_a, mid_b, zk_root_1) = engine
        .execute_step2_homomorphic_balance_transition(
            party_a, party_b, 10_000_000, 5_000_000, 3_000_000, &blinding,
        )
        .expect("Transfer A to B");
    assert_ne!(mid_a, init_a);
    assert_ne!(mid_b, init_b);
    assert_ne!(zk_root_1, [0u8; 32]);

    // Step 2: Backward transfer B -> A (1,000,000, delta = -1_000_000)
    // New balances before: A = 7M, B = 8M
    let (final_a, final_b, zk_root_2) = engine
        .execute_step2_homomorphic_balance_transition(
            party_a, party_b, 7_000_000, 8_000_000, -1_000_000, &blinding,
        )
        .expect("Transfer B to A");
    assert_ne!(final_a, mid_a);
    assert_ne!(final_b, mid_b);
    assert_ne!(zk_root_2, zk_root_1);

    // Overdraft test: Party B attempts to transfer 10M when having only 8M
    let err_overdraft = engine.execute_step2_homomorphic_balance_transition(
        party_a,
        party_b,
        7_000_000,
        8_000_000,
        -10_000_000, // exceeds party B's 8M
        &blinding,
    );
    assert_eq!(
        err_overdraft,
        Err(ConfidentialChannelError::InsufficientChannelBalance {
            available: 8_000_000,
            required: 10_000_000,
        })
    );
}

#[test]
fn integration_stage94_dispute_settlement_and_slo_enforcement() {
    let mac_key = [0x62u8; 32];
    let party_a = HgeiV3([0x35u8; 32]);
    let party_b = HgeiV3([0x45u8; 32]);
    let blinding = [0x75u8; 32];
    let session_uuid = [0x85u8; 16];
    let engine = ConfidentialStateChannelEngine::new();

    // 1. Valid execution with dispute timeout
    let valid_desc = engine
        .run_full_confidential_channel(
            100,
            101,
            party_a,
            party_b,
            1_000_000,
            1_000_000,
            100_000,
            blinding,
            3600,
            session_uuid,
            2_500_000,
            &mac_key,
        )
        .expect("Valid run");
    assert_eq!(valid_desc.dispute_timeout_seconds, 3600);

    // 2. Latency SLO bound violation rejection (> 8.0 ms)
    let slo_violation = engine.run_full_confidential_channel(
        101,
        102,
        party_a,
        party_b,
        900_000,
        1_100_000,
        50_000,
        blinding,
        3600,
        session_uuid,
        MAX_CHANNEL_LATENCY_NS + 1, // 8.000001 ms
        &mac_key,
    );
    assert_eq!(
        slo_violation,
        Err(ConfidentialChannelError::ChannelLatencySloViolated {
            latency_ns: MAX_CHANNEL_LATENCY_NS + 1,
            max_ns: MAX_CHANNEL_LATENCY_NS
        })
    );

    // 3. Monotonic turn sequence replay rejection
    let replay_violation = engine.run_full_confidential_channel(
        101,
        101, // equal sequence
        party_a,
        party_b,
        900_000,
        1_100_000,
        50_000,
        blinding,
        3600,
        session_uuid,
        2_000_000,
        &mac_key,
    );
    assert_eq!(
        replay_violation,
        Err(ConfidentialChannelError::InvalidTurnProgression {
            previous: 101,
            attempted: 101
        })
    );
}
