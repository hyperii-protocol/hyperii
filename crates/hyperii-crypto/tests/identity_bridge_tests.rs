#![forbid(unsafe_code)]
//! # Stage 90 Integration Tests: Sovereign Zero-Knowledge Identity Bridges & Cross-Substrate Interoperability
//!
//! Master Specification Chapter 3, 4, 10, 15, 74; Table 11.4;
//! `CONF-072`, `ADR-002`, `ADR-004`, `ADR-302`, `ADR-304`, `ADR-340`, `ADR-346`.

use hyperii_crypto::identity_bridge::{
    IdentityBridgeDescriptor, IdentityBridgeEngine, IdentityBridgeError, FLAG_ALL_COMPLETED,
    IDENTITY_BRIDGE_MAGIC, IDENTITY_BRIDGE_WIRE_LEN, MAX_IDENTITY_BRIDGE_LATENCY_NS,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage90_identity_bridge_wire_codec_and_tamper_matrix() {
    let mac_key = [0x7Cu8; 32];
    let subject = HgeiV3([0x31u8; 32]);
    let issuer = HgeiV3([0x42u8; 32]);
    let zk_commitment = [0x53u8; 32];
    let state_root = [0x64u8; 32];
    let rev_root = [0x10u8; 32];
    let claim_uuid = [0x75u8; 16];

    let engine = IdentityBridgeEngine::new();
    let did_uri = "did:hyperii:hgei1testsubjectidentitybridgenode31";

    let desc = engine
        .run_full_identity_bridge(
            100,
            101,
            did_uri,
            subject,
            issuer,
            5,
            claim_uuid,
            250_000,
            100_000,
            zk_commitment,
            "cosmos-ibc-hyperii",
            state_root,
            rev_root,
            1_950_000, // 1.95 ms < 8.0 ms SLO
            &mac_key,
        )
        .expect("Identity bridge full walkthrough should succeed");

    let wire = desc.encode();
    assert_eq!(wire.len(), IDENTITY_BRIDGE_WIRE_LEN);
    assert_eq!(&wire[0..4], &IDENTITY_BRIDGE_MAGIC);
    assert_eq!(desc.magic, IDENTITY_BRIDGE_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert_eq!(desc.credential_schema_id, 5);
    assert_eq!(desc.bridge_sequence_number, 101);

    let decoded =
        IdentityBridgeDescriptor::decode(&wire).expect("Descriptor decoding should succeed");
    assert_eq!(desc, decoded);
    assert!(decoded.verify_mac(&mac_key).is_ok());

    // 16-point tamper rejection matrix
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 220];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        if let Ok(t_desc) = IdentityBridgeDescriptor::decode(&tampered) {
            assert!(
                t_desc.verify_mac(&mac_key).is_err(),
                "Tampered descriptor at offset {offset} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage90_sovereign_did_resolution_and_zk_predicate_flow() {
    let engine = IdentityBridgeEngine::new();
    let mac_key = [0x8Du8; 32];
    let subject = HgeiV3([0x55u8; 32]);
    let issuer = HgeiV3([0x66u8; 32]);
    let claim_uuid = [0x99u8; 16];
    let zk_commitment = [0xAAu8; 32];
    let foreign_state_root = [0xBBu8; 32];
    let rev_root = [0x00u8; 32];

    // 1. Valid DID format
    let did_uri = "did:hyperii:hgei1meshsovereignagentidentity55";
    let desc = engine
        .run_full_identity_bridge(
            50,
            51,
            did_uri,
            subject,
            issuer,
            3,
            claim_uuid,
            75_000,
            50_000,
            zk_commitment,
            "ethereum-beacon-root",
            foreign_state_root,
            rev_root,
            2_450_000, // 2.45 ms < 8.0 ms SLO
            &mac_key,
        )
        .expect("Valid DID and ZK predicate verification should succeed");

    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert_eq!(desc.bridge_sequence_number, 51);
    assert!(desc.verify_mac(&mac_key).is_ok());

    // 2. Step 1 direct DID resolution check
    let doc_hash = engine
        .execute_step1_did_document_resolution(did_uri, &subject)
        .expect("DID document resolution should succeed");
    assert_ne!(doc_hash, [0u8; 32]);

    // 3. Step 2 direct ZK predicate check
    let zk_ok = engine
        .execute_step2_zk_predicate_verification(100, 50, &zk_commitment)
        .expect("ZK predicate verification should succeed");
    assert!(zk_ok);

    // 4. Step 3 direct cross-substrate anchor check
    let anchor = engine
        .execute_step3_cross_substrate_header_anchor("solana-root", &foreign_state_root)
        .expect("Cross-substrate header anchor should succeed");
    assert_ne!(anchor, [0u8; 32]);
}

#[test]
fn integration_stage90_revocation_accumulator_and_slo_enforcement() {
    let engine = IdentityBridgeEngine::new();
    let mac_key = [0x9Eu8; 32];
    let subject = HgeiV3([0x77u8; 32]);
    let issuer = HgeiV3([0x88u8; 32]);
    let did_uri = "did:hyperii:valid-agent";
    let claim_uuid = [0x12u8; 16];
    let zk_commitment = [0xCCu8; 32];
    let foreign_state_root = [0xDDu8; 32];

    // 1. Non-monotonic sequence progression rejected
    let res_seq = engine.run_full_identity_bridge(
        100,
        99, // 99 < 100
        did_uri,
        subject,
        issuer,
        1,
        claim_uuid,
        100,
        50,
        zk_commitment,
        "polkadot-relay",
        foreign_state_root,
        [0u8; 32],
        1_500_000,
        &mac_key,
    );
    assert!(matches!(
        res_seq,
        Err(IdentityBridgeError::InvalidSequenceProgression {
            previous: 100,
            attempted: 99
        })
    ));

    // 2. Revoked credential leaf in accumulator rejected
    let res_rev = engine.run_full_identity_bridge(
        100,
        101,
        did_uri,
        subject,
        issuer,
        1,
        claim_uuid,
        100,
        50,
        zk_commitment,
        "polkadot-relay",
        foreign_state_root,
        [0xFFu8; 32], // Revoked sentinel
        1_500_000,
        &mac_key,
    );
    assert!(matches!(
        res_rev,
        Err(IdentityBridgeError::CredentialRevoked { .. })
    ));

    // 3. Failed ZK predicate threshold rejected
    let res_zk = engine.run_full_identity_bridge(
        100,
        101,
        did_uri,
        subject,
        issuer,
        1,
        claim_uuid,
        30, // claim 30 < min threshold 50
        50,
        zk_commitment,
        "polkadot-relay",
        foreign_state_root,
        [0u8; 32],
        1_500_000,
        &mac_key,
    );
    assert_eq!(
        res_zk,
        Err(IdentityBridgeError::ZkPredicateVerificationFailed)
    );

    // 4. Latency SLO bound violation rejected (> 8.0 ms)
    let res_slo = engine.run_full_identity_bridge(
        100,
        101,
        did_uri,
        subject,
        issuer,
        1,
        claim_uuid,
        100,
        50,
        zk_commitment,
        "polkadot-relay",
        foreign_state_root,
        [0u8; 32],
        9_000_000, // 9.0 ms > 8.0 ms SLO
        &mac_key,
    );
    assert_eq!(
        res_slo,
        Err(IdentityBridgeError::BridgeLatencySloViolated {
            latency_ns: 9_000_000,
            max_ns: MAX_IDENTITY_BRIDGE_LATENCY_NS,
        })
    );
}
