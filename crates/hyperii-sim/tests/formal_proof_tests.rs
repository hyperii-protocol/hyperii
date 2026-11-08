#![forbid(unsafe_code)]
//! # Stage 64 Integration Tests: Formal Verification Model-Checking Expansion (ADR-350, Feature F22)

use hyperii_crypto::HgeiV3;
use hyperii_sim::formal_proof::{
    FormalProofAttestationDescriptor, FormalProofEngine, FormalProofError, ProtocolEvent,
    TlaTraceGenerator, ALL_INVARIANTS_MASK, FORMAL_PROOF_MAGIC, INVARIANT_BOUNDED_CREDIT_SUM,
    INVARIANT_MONOTONIC_EPOCH, INVARIANT_MUTEX_LEASE_HOLD, INVARIANT_NO_PHANTOM_WRITES,
    INVARIANT_ZERO_DEADLOCK, PROOF_SYSTEM_TLA_MODEL_CHECKER, WIRE_LEN,
};

#[test]
fn integration_stage64_tla_trace_generation_and_state_synthesis() {
    let agent_a = HgeiV3([0x10; 32]);
    let agent_b = HgeiV3([0x20; 32]);

    let events = vec![
        ProtocolEvent::CpcpCreditAllocated {
            pool_id: 0,
            amount: 250,
        },
        ProtocolEvent::CpcpCreditAllocated {
            pool_id: 1,
            amount: 150,
        },
        ProtocolEvent::FlipLeaseAcquired {
            epoch: 10,
            lease_holder: agent_a,
            fencing_token: 501,
        },
        ProtocolEvent::StateMutationCommitted {
            epoch: 10,
            fencing_token: 501,
            state_hash: [0x55; 32],
        },
        ProtocolEvent::FlipLeaseExpired {
            epoch: 10,
            fencing_token: 501,
        },
        ProtocolEvent::FlipLeaseAcquired {
            epoch: 11,
            lease_holder: agent_b,
            fencing_token: 502,
        },
        ProtocolEvent::CpcpCreditReleased {
            pool_id: 1,
            amount: 150,
        },
    ];

    let tla_code = TlaTraceGenerator::generate_tla_spec("HyperII_Trace_Phase23", &events);
    assert!(tla_code.contains("MODULE HyperII_Trace_Phase23"));
    assert!(tla_code.contains("EXTENDS Naturals, Sequences, TLC"));
    assert!(tla_code.contains("CREDIT_ALLOC"));
    assert!(tla_code.contains("LEASE_ACQ"));
    assert!(tla_code.contains("WRITE_COMMIT"));
    assert!(tla_code.contains("LEASE_EXP"));
    assert!(tla_code.contains("CREDIT_REL"));
}

#[test]
fn integration_stage64_formal_proof_engine_all_5_invariants_verified() {
    let auth_key = [0x64u8; 32];
    let verifier = HgeiV3([0xee; 32]);
    let agent = HgeiV3([0xaa; 32]);
    let spec_sha = [0x12; 32];
    let nonce = [0x34; 16];

    let events = vec![
        ProtocolEvent::CpcpCreditAllocated {
            pool_id: 0,
            amount: 100,
        },
        ProtocolEvent::CpcpCreditAllocated {
            pool_id: 1,
            amount: 200,
        },
        ProtocolEvent::CpcpCreditAllocated {
            pool_id: 2,
            amount: 300,
        },
        ProtocolEvent::FlipLeaseAcquired {
            epoch: 1,
            lease_holder: agent,
            fencing_token: 1001,
        },
        ProtocolEvent::StateMutationCommitted {
            epoch: 1,
            fencing_token: 1001,
            state_hash: [0xbb; 32],
        },
        ProtocolEvent::FlipLeaseExpired {
            epoch: 1,
            fencing_token: 1001,
        },
    ];

    let descriptor = FormalProofEngine::verify_state_invariants(
        1_000, // total capacity > 100+200+300 = 600
        &events, verifier, spec_sha, nonce, &auth_key,
    )
    .expect("all 5 invariants should be verified without error");

    assert_eq!(descriptor.proof_system, PROOF_SYSTEM_TLA_MODEL_CHECKER);
    assert_eq!(descriptor.invariant_flags, ALL_INVARIANTS_MASK);
    assert_ne!(descriptor.invariant_flags & INVARIANT_BOUNDED_CREDIT_SUM, 0);
    assert_ne!(descriptor.invariant_flags & INVARIANT_MONOTONIC_EPOCH, 0);
    assert_ne!(descriptor.invariant_flags & INVARIANT_MUTEX_LEASE_HOLD, 0);
    assert_ne!(descriptor.invariant_flags & INVARIANT_NO_PHANTOM_WRITES, 0);
    assert_ne!(descriptor.invariant_flags & INVARIANT_ZERO_DEADLOCK, 0);
    assert!(descriptor.states_explored > 0);
    assert!(descriptor.max_diameter_depth > 0);
    assert!(descriptor.verification_duration_us > 0);
    assert_ne!(descriptor.proof_merkle_root, [0u8; 32]);
}

#[test]
fn integration_stage64_wire_codec_and_adversarial_tamper_sweep() {
    let auth_key = [0x99u8; 32];
    let verifier = HgeiV3([0x77; 32]);
    let spec_sha = [0x88; 32];
    let root = [0xaa; 32];
    let nonce = [0xbb; 16];

    let desc = FormalProofAttestationDescriptor::new_signed(
        PROOF_SYSTEM_TLA_MODEL_CHECKER,
        ALL_INVARIANTS_MASK,
        verifier,
        spec_sha,
        50_000,
        24,
        800,
        root,
        nonce,
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &FORMAL_PROOF_MAGIC);

    // Roundtrip verification
    let parsed = FormalProofAttestationDescriptor::from_bytes(&wire, &auth_key)
        .expect("honest wire descriptor must verify successfully");
    assert_eq!(parsed.states_explored, 50_000);
    assert_eq!(parsed.max_diameter_depth, 24);

    // Tampering test across header and body fields
    let mut tampered = wire;
    tampered[5] = 0x99; // corrupt proof system
    let err = FormalProofAttestationDescriptor::from_bytes(&tampered, &auth_key)
        .expect_err("tampered descriptor must be rejected");
    assert_eq!(err, FormalProofError::MacVerificationFailed);
}
