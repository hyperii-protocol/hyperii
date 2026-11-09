#![forbid(unsafe_code)]
//! # Stage 106: Zero-Knowledge Anonymous Attribute Credentials Integration Tests

use hyperii_crypto::anonymous_credential::{
    AnonymousCredentialDescriptor, AnonymousCredentialEngine, AnonymousCredentialError,
    CredentialAttributes, ANON_CREDENTIAL_WIRE_LEN, PREDICATE_ACCREDITED_INVESTOR,
    PREDICATE_AGE_MIN_18, PREDICATE_CLEARANCE_MIN_L2, PREDICATE_JURISDICTION_MASK,
};
use hyperii_crypto::HgeiV3;
use std::time::Instant;

#[test]
fn integration_stage106_anonymous_credential_lifecycle() {
    let mut engine = AnonymousCredentialEngine::new([0x12u8; 32]);
    let issuer = HgeiV3([0x34u8; 32]);
    let subject = HgeiV3([0x56u8; 32]);
    let blinding_secret = [0x78u8; 32];

    let attrs = CredentialAttributes {
        age: 32,
        jurisdiction_bits: 0x02, // US jurisdiction
        clearance_level: 4,      // L4 Top Secret
        is_accredited: true,
        attribute_entropy: [0x9Au8; 32],
    };

    // Step 1: Blinded credential issuance
    let (commitment, sig_root) = engine
        .execute_step1_blinded_credential_issue(issuer, subject, &attrs, &blinding_secret)
        .expect("step 1 issuance success");
    assert_ne!(commitment, [0u8; 32]);
    assert_ne!(sig_root, [0u8; 32]);

    // Step 2: Evaluate ZK predicates
    let mask = PREDICATE_AGE_MIN_18
        | PREDICATE_JURISDICTION_MASK
        | PREDICATE_CLEARANCE_MIN_L2
        | PREDICATE_ACCREDITED_INVESTOR;
    let (zk_root, count) = engine
        .execute_step2_evaluate_zk_predicate(
            issuer,
            subject,
            &commitment,
            &attrs,
            &blinding_secret,
            mask,
        )
        .expect("step 2 predicate success");
    assert_eq!(count, 4);
    assert_ne!(zk_root, [0u8; 32]);

    // Step 3: Verify and latch into credential epoch
    let start_time = Instant::now();
    let desc = engine
        .execute_step3_verify_and_latch_credential(
            issuer,
            subject,
            commitment,
            zk_root,
            count,
            mask,
            1,
            86_400_000_000_000, // 24 hours
            start_time,
        )
        .expect("step 3 latch success");

    assert_eq!(desc.credential_epoch, 1);
    assert_eq!(desc.disclosed_attributes_count, 4);
    assert_eq!(desc.issuer_hgei, issuer);
    assert_eq!(desc.subject_hgei, subject);
    assert_eq!(desc.predicate_type_bitmask, mask);

    // Wire verification
    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), ANON_CREDENTIAL_WIRE_LEN);
    let parsed = AnonymousCredentialDescriptor::from_wire_bytes(&wire).expect("parse valid wire");
    assert_eq!(parsed.credential_epoch, 1);
    assert_eq!(parsed.disclosed_attributes_count, 4);
}

#[test]
fn integration_stage106_anonymous_credential_16_point_tamper_matrix() {
    let mut engine = AnonymousCredentialEngine::new([0x33u8; 32]);
    let issuer = HgeiV3([0x44u8; 32]);
    let subject = HgeiV3([0x55u8; 32]);
    let blinding_secret = [0x66u8; 32];

    let attrs = CredentialAttributes {
        age: 28,
        jurisdiction_bits: 0x01,
        clearance_level: 2,
        is_accredited: true,
        attribute_entropy: [0x77u8; 32],
    };

    let (commitment, _) = engine
        .execute_step1_blinded_credential_issue(issuer, subject, &attrs, &blinding_secret)
        .unwrap();
    let mask = PREDICATE_AGE_MIN_18;
    let (zk_root, count) = engine
        .execute_step2_evaluate_zk_predicate(
            issuer,
            subject,
            &commitment,
            &attrs,
            &blinding_secret,
            mask,
        )
        .unwrap();

    let desc = engine
        .execute_step3_verify_and_latch_credential(
            issuer,
            subject,
            commitment,
            zk_root,
            count,
            mask,
            1,
            3_600_000_000_000,
            Instant::now(),
        )
        .unwrap();

    let wire = desc.to_wire_bytes();
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 176, 230];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x01; // single-bit flip
        let res = AnonymousCredentialDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Offset {} must fail verification under bit flip",
            offset
        );
    }
}

#[test]
fn integration_stage106_anonymous_credential_latency_slo_and_regression_enforcement() {
    let mut engine = AnonymousCredentialEngine::new([0x77u8; 32]);
    let issuer = HgeiV3([0x88u8; 32]);
    let subject = HgeiV3([0x99u8; 32]);
    let blinding_secret = [0xAAu8; 32];

    let attrs = CredentialAttributes {
        age: 30,
        jurisdiction_bits: 0x03,
        clearance_level: 3,
        is_accredited: true,
        attribute_entropy: [0xBBu8; 32],
    };

    let (commitment, _) = engine
        .execute_step1_blinded_credential_issue(issuer, subject, &attrs, &blinding_secret)
        .unwrap();
    let mask = PREDICATE_AGE_MIN_18;
    let (zk_root, count) = engine
        .execute_step2_evaluate_zk_predicate(
            issuer,
            subject,
            &commitment,
            &attrs,
            &blinding_secret,
            mask,
        )
        .unwrap();

    // Advance to epoch 5
    engine
        .execute_step3_verify_and_latch_credential(
            issuer,
            subject,
            commitment,
            zk_root,
            count,
            mask,
            5,
            1_000_000_000,
            Instant::now(),
        )
        .expect("epoch 5 accepted");

    // Epoch regression (5 <= 5)
    let err_regress = engine.execute_step3_verify_and_latch_credential(
        issuer,
        subject,
        commitment,
        zk_root,
        count,
        mask,
        5,
        1_000_000_000,
        Instant::now(),
    );
    assert_eq!(
        err_regress,
        Err(AnonymousCredentialError::InvalidEpochProgression {
            previous: 5,
            attempted: 5,
        })
    );

    // Epoch regression (2 < 5)
    let err_regress2 = engine.execute_step3_verify_and_latch_credential(
        issuer,
        subject,
        commitment,
        zk_root,
        count,
        mask,
        2,
        1_000_000_000,
        Instant::now(),
    );
    assert_eq!(
        err_regress2,
        Err(AnonymousCredentialError::InvalidEpochProgression {
            previous: 5,
            attempted: 2,
        })
    );
}
