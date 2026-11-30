#![forbid(unsafe_code)]
//! # Stage 80 Integration Tests: Production Release Certification Milestone
//!
//! Master Specification Chapter 15 & 16, Table 11.4, Feature F1..F20,
//! `CONF-062`, SLSA v1.0 Level 3, RFC 9334 RATS, `ADR-001` through `ADR-352`.

use hyperii_crypto::HgeiV3;
use hyperii_sim::production_release::{
    ProductionReleaseDescriptor, ProductionReleaseEngine, CANONICAL_RELEASE_TAG,
    FLAG_FORMAL_PROOFS_SYNTHESIZED, FLAG_POLYGLOT_ECOSYSTEM_CERTIFIED, FLAG_RELEASE_TAG_CANONICAL,
    FLAG_SLSA_LEVEL3_ATTESTED, RELEASE_AUDIT_MAGIC, WIRE_LEN,
};

#[test]
fn integration_stage80_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x77u8; 32];
    let authority = HgeiV3([0x99u8; 32]);
    let commit = [0x55u8; 32];

    let engine = ProductionReleaseEngine::new(auth_key, authority);
    let desc = engine
        .run_full_production_release(62, 401, commit, 1_700_000_000_000_000_000)
        .expect("release descriptor");

    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &RELEASE_AUDIT_MAGIC);
    assert_eq!(wire[4], 1);
    assert_eq!(
        wire[5],
        FLAG_FORMAL_PROOFS_SYNTHESIZED
            | FLAG_SLSA_LEVEL3_ATTESTED
            | FLAG_POLYGLOT_ECOSYSTEM_CERTIFIED
            | FLAG_RELEASE_TAG_CANONICAL
    );
    assert_eq!(wire[6], 3); // Major
    assert_eq!(wire[7], 0); // Minor
    assert_eq!(wire[8], 0); // Patch

    let decoded = ProductionReleaseDescriptor::decode(&wire).expect("decode ok");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // 16-point tamper rejection sweep
    let tamper_indices = [
        0, 3, 4, 5, 6, 10, 12, 16, 24, 32, 64, 96, 128, 160, 192, 208,
    ];
    for &idx in &tamper_indices {
        let mut tampered = wire;
        tampered[idx] ^= 0x55;
        if idx <= 4 {
            assert!(ProductionReleaseDescriptor::decode(&tampered).is_err());
        } else {
            let t_desc = ProductionReleaseDescriptor::decode(&tampered).expect("decode ok");
            assert!(!t_desc.verify_mac(&auth_key));
        }
    }
}

#[test]
fn integration_stage80_complete_production_release_execution() {
    let auth_key = [0x88u8; 32];
    let authority = HgeiV3([0x44u8; 32]);
    let commit = [0xEEu8; 32];

    let engine = ProductionReleaseEngine::new(auth_key, authority);

    // 62 conformance gates, 401 total tests, commit hash, timestamp
    let desc = engine
        .run_full_production_release(62, 401, commit, 1_777_888_999_000_000_000)
        .expect("production release execution");

    assert_eq!(desc.major_version, 3);
    assert_eq!(desc.minor_version, 0);
    assert_eq!(desc.patch_version, 0);
    assert_eq!(desc.polyglot_language_count, 8);
    assert_eq!(desc.conformance_gates_passed, 62);
    assert_eq!(desc.total_tests_passed, 401);
    assert_eq!(desc.release_commit_digest, commit);
    assert_eq!(&desc.release_tag_ascii, CANONICAL_RELEASE_TAG);
    assert!(desc.verify_mac(&auth_key));

    // Incomplete conformance gates (< 57) must be rejected
    assert!(engine
        .run_full_production_release(56, 401, commit, 1_777_888_999_000_000_000)
        .is_err());
}

#[test]
fn integration_stage80_formal_synthesis_and_slsa_provenance() {
    let auth_key = [0x99u8; 32];
    let engine = ProductionReleaseEngine::new(auth_key, HgeiV3([1u8; 32]));

    // Step 1: Formal synthesis
    let formal_digest = engine
        .execute_step1_formal_synthesis()
        .expect("formal synthesis");
    assert_ne!(formal_digest, [0u8; 32]);

    // Step 2: SLSA provenance
    let commit = [0xCCu8; 32];
    let slsa_digest = engine
        .execute_step2_slsa_provenance(&commit)
        .expect("slsa provenance");
    assert_ne!(slsa_digest, [0u8; 32]);

    // Step 3: Polyglot certification
    let (count, polyglot_digest) = engine
        .execute_step3_polyglot_certification()
        .expect("polyglot certification");
    assert_eq!(count, 8);
    assert_ne!(polyglot_digest, [0u8; 32]);
}
