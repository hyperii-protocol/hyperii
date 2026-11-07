//! Stage 41: Autonomous Swarm MPC Key Sharding & Ephemeral Delegated Identity Integration Tests (ADR-327)

use hyperii_crypto::{DomainContext, HgeiV3};
use hyperii_hcs::mpc::{
    delegation_scope, DelegatedAgentCredential, MpcAggregator, MpcError, MpcSwarmSession,
    ShamirSecretSharing,
};

#[test]
fn integration_stage41_shamir_lagrange_threshold_invariance() {
    let secret = [0x5A; 32];
    let seed = [0x99; 32];
    let threshold = 3;
    let total = 7;

    let shares = ShamirSecretSharing::split_secret(&secret, threshold, total, &seed)
        .expect("Split must succeed");
    assert_eq!(shares.len(), 7);

    // Verify all 35 combinations of 3 shares from 7 reconstruct the identical secret
    let mut combinations_tested = 0;
    for i in 0..7 {
        for j in (i + 1)..7 {
            for k in (j + 1)..7 {
                let subset = vec![shares[i].clone(), shares[j].clone(), shares[k].clone()];
                let reconstructed = ShamirSecretSharing::reconstruct_secret(&subset)
                    .expect("Reconstruction must succeed for any 3 shares");
                assert_eq!(
                    reconstructed, secret,
                    "Combination ({}, {}, {}) failed to reconstruct secret",
                    i, j, k
                );
                combinations_tested += 1;
            }
        }
    }
    assert_eq!(combinations_tested, 35);

    // Verify any 2 shares strictly fail
    for i in 0..7 {
        for j in (i + 1)..7 {
            let subset_2 = vec![shares[i].clone(), shares[j].clone()];
            assert!(matches!(
                ShamirSecretSharing::reconstruct_secret(&subset_2),
                Err(MpcError::InsufficientShares {
                    provided: 2,
                    required: 3
                })
            ));
        }
    }
}

#[test]
fn integration_stage41_delegated_credential_attenuation_and_fencing() {
    let issuer_sk = [0x7A; 32];
    let issuer_pk = DomainContext::HcapCapabilityToken.derive_public_key(&issuer_sk);
    let issuer_hgei = HgeiV3(issuer_pk);
    let worker_hgei = HgeiV3([0x33; 32]);

    let mut cred = DelegatedAgentCredential {
        issuer_hgei,
        delegate_hgei: worker_hgei,
        session_id: [0xDE; 16],
        scope_flags: delegation_scope::READ_ONLY | delegation_scope::SPEND_LIMIT,
        max_budget_cents: 25_000, // $250.00
        valid_from_epoch: 10_000,
        valid_until_epoch: 50_000,
        mpc_threshold: 2,
        mpc_total_shares: 4,
        root_vk: [0x55; 32],
        signature: [0u8; 64],
    };

    cred.sign_with_issuer_key(&issuer_sk);
    assert!(cred.verify_signature().is_ok());

    // 1. Valid invocations within boundaries
    assert!(cred
        .check_scope(25_000, delegation_scope::READ_ONLY, 0)
        .is_ok());
    assert!(cred
        .check_scope(25_000, delegation_scope::SPEND_LIMIT, 20_000)
        .is_ok());
    assert!(cred
        .check_scope(25_000, delegation_scope::SPEND_LIMIT, 25_000)
        .is_ok());

    // 2. Budget violation
    assert!(matches!(
        cred.check_scope(25_000, delegation_scope::SPEND_LIMIT, 25_001),
        Err(MpcError::BudgetExceeded {
            requested_cents: 25_001,
            max_cents: 25_000
        })
    ));

    // 3. Unauthorized scope: EXECUTE_TOOL and STATE_COMMIT
    assert!(matches!(
        cred.check_scope(25_000, delegation_scope::EXECUTE_TOOL, 0),
        Err(MpcError::ScopeViolation {
            requested_flag: delegation_scope::EXECUTE_TOOL,
            permitted_flags: _,
        })
    ));
    assert!(matches!(
        cred.check_scope(25_000, delegation_scope::STATE_COMMIT, 0),
        Err(MpcError::ScopeViolation { .. })
    ));

    // 4. Pre-inception epoch
    assert!(matches!(
        cred.check_scope(9_999, delegation_scope::READ_ONLY, 0),
        Err(MpcError::ExpiredDelegation {
            current_epoch: 9_999,
            ..
        })
    ));

    // 5. Expired epoch
    assert!(matches!(
        cred.check_scope(50_001, delegation_scope::READ_ONLY, 0),
        Err(MpcError::ExpiredDelegation {
            current_epoch: 50_001,
            ..
        })
    ));

    // 6. Wire roundtrip & bit-level tamper resistance
    let wire = cred.to_bytes();
    assert_eq!(wire.len(), DelegatedAgentCredential::WIRE_LEN);

    // Corrupt critical bytes
    for byte_offset in [
        0, 31, 32, 63, 64, 79, 80, 83, 84, 91, 92, 107, 108, 109, 112, 143, 144, 207,
    ] {
        let mut tampered_wire = wire;
        tampered_wire[byte_offset] ^= 0x01;
        let tampered_cred = DelegatedAgentCredential::from_bytes(&tampered_wire)
            .expect("Decoding should succeed even on mutated payload");
        assert_eq!(
            tampered_cred.verify_signature(),
            Err(MpcError::SignatureVerificationFailed),
            "Tampering byte {} should fail verification",
            byte_offset
        );
    }
}

#[test]
fn integration_stage41_mpc_distributed_swarm_session() {
    let root_secret = [0x44; 32];
    let seed = [0xEE; 32];
    let threshold = 3;
    let total = 5;

    let shares = ShamirSecretSharing::split_secret(&root_secret, threshold, total, &seed).unwrap();

    let authorized_nodes = vec![
        HgeiV3([0x10; 32]),
        HgeiV3([0x20; 32]),
        HgeiV3([0x30; 32]),
        HgeiV3([0x40; 32]),
        HgeiV3([0x50; 32]),
    ];

    let rogue_node = HgeiV3([0x99; 32]);

    let cred = DelegatedAgentCredential {
        issuer_hgei: HgeiV3([0xAA; 32]),
        delegate_hgei: HgeiV3([0xBB; 32]),
        session_id: [0x55; 16],
        scope_flags: delegation_scope::EXECUTE_TOOL,
        max_budget_cents: 0,
        valid_from_epoch: 100,
        valid_until_epoch: 1000,
        mpc_threshold: threshold,
        mpc_total_shares: total,
        root_vk: root_secret,
        signature: [0u8; 64],
    };

    let mut session = MpcSwarmSession::new(cred, authorized_nodes.clone());
    let action_digest = [0x77; 32];

    // 1. Rogue node attempt rejected
    let rogue_partial = MpcAggregator::sign_partial(&shares[0], rogue_node, &action_digest);
    assert!(matches!(
        session.submit_partial_signature(rogue_partial, &action_digest),
        Err(MpcError::UnauthorizedSigner(_))
    ));

    // 2. Node 2 signs (Share index 2)
    let p2 = MpcAggregator::sign_partial(&shares[1], authorized_nodes[1], &action_digest);
    assert!(!session
        .submit_partial_signature(p2.clone(), &action_digest)
        .unwrap());

    // 3. Duplicate submission rejected
    assert!(matches!(
        session.submit_partial_signature(p2, &action_digest),
        Err(MpcError::DuplicateShareIndex(2))
    ));

    // 4. Node 4 signs (Share index 4)
    let p4 = MpcAggregator::sign_partial(&shares[3], authorized_nodes[3], &action_digest);
    assert!(!session
        .submit_partial_signature(p4, &action_digest)
        .unwrap());

    // 5. Premature finalization rejected (< 3 shares)
    assert!(matches!(
        session.finalize_attestation(&shares, &action_digest, 500),
        Err(MpcError::InsufficientShares {
            provided: 2,
            required: 3
        })
    ));

    // 6. Node 5 signs (Share index 5, reaches quorum of 3)
    let p5 = MpcAggregator::sign_partial(&shares[4], authorized_nodes[4], &action_digest);
    assert!(session
        .submit_partial_signature(p5, &action_digest)
        .unwrap());

    // 7. Successful finalization
    let attestation = session
        .finalize_attestation(&shares, &action_digest, 500)
        .expect("Attestation finalization must succeed");

    assert_eq!(attestation.session_id, [0x55; 16]);
    assert_eq!(attestation.action_digest, action_digest);
    assert_eq!(attestation.quorum_indices, vec![2, 4, 5]);
    assert_eq!(attestation.timestamp_epoch, 500);

    // 8. Aggregated signature verified against root secret
    assert!(MpcAggregator::verify_aggregated_signature(
        &root_secret,
        &action_digest,
        &attestation.aggregated_signature
    ));
}
