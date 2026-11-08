#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-crypto` Stage 60 Human-Meaningful Naming, Petname Systems & Trust UX Verification Protocol (`ADR-346`)

use hyperii_crypto::naming::{
    compute_sas_numeric, compute_sas_words, ClaimType, EntityClaimDescriptor, NamingError,
    PetnameRegistry, TrustLevel, NAMING_MAGIC, WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage60_petname_resolution_and_spoofing_resistance() {
    let mut registry = PetnameRegistry::new();

    let alice = HgeiV3::from_inception_bytes(b"hyperii:identity:alice:genesis");
    let bob = HgeiV3::from_inception_bytes(b"hyperii:identity:bob:genesis");
    let attacker = HgeiV3::from_inception_bytes(b"hyperii:identity:attacker:genesis");

    // 1. Assign local petname to Alice
    registry
        .assign_petname("alice-primary", alice)
        .expect("assign valid petname succeeds");
    assert_eq!(registry.resolve_petname("alice-primary"), Some(alice));
    assert_eq!(registry.get_petname(&alice), Some("alice-primary"));

    // 2. Assign local petname to Bob
    registry
        .assign_petname("bob-gateway", bob)
        .expect("assign valid petname succeeds");
    assert_eq!(registry.resolve_petname("bob-gateway"), Some(bob));
    assert_eq!(registry.get_petname(&bob), Some("bob-gateway"));

    // 3. Attacker attempts to claim "alice-primary" -> must fail with PetnameAlreadyExists
    let attack_err = registry
        .assign_petname("alice-primary", attacker)
        .expect_err("petname collision must be rejected to prevent address spoofing");
    assert_eq!(
        attack_err,
        NamingError::PetnameAlreadyExists("alice-primary".to_string())
    );

    // 4. Re-assigning same petname to same HGEI is idempotent (no-op success)
    assert!(registry.assign_petname("alice-primary", alice).is_ok());

    // 5. Updating Alice to a new petname moves the association cleanly
    assert!(registry.assign_petname("alice-work", alice).is_ok());
    assert_eq!(registry.resolve_petname("alice-work"), Some(alice));
    assert_eq!(registry.resolve_petname("alice-primary"), None);
    assert_eq!(registry.get_petname(&alice), Some("alice-work"));

    // 6. Invalid petname syntax checks
    assert!(matches!(
        registry.assign_petname("", alice),
        Err(NamingError::InvalidPetname(_))
    ));
    assert!(matches!(
        registry.assign_petname("name with spaces", alice),
        Err(NamingError::InvalidPetname(_))
    ));
    let long_name = "a".repeat(65);
    assert!(matches!(
        registry.assign_petname(&long_name, alice),
        Err(NamingError::InvalidPetname(_))
    ));
}

#[test]
fn integration_stage60_short_authentication_string_and_kel_fork_audit() {
    let mut registry = PetnameRegistry::new();
    let peer_hgei = HgeiV3::from_inception_bytes(b"hyperii:peer:sovereign:agent");

    // 1. Out-of-Band Short Authentication String (SAS) generation
    let honest_transcript = [0x42u8; 32];
    let sas_num_a = compute_sas_numeric(&honest_transcript);
    let sas_num_b = compute_sas_numeric(&honest_transcript);
    assert_eq!(
        sas_num_a, sas_num_b,
        "Identical transcripts yield identical SAS"
    );
    assert!((100_000..=999_999).contains(&sas_num_a));

    let sas_words_a = compute_sas_words(&honest_transcript);
    let sas_words_b = compute_sas_words(&honest_transcript);
    assert_eq!(sas_words_a, sas_words_b);
    assert_eq!(sas_words_a.len(), 4);

    // 2. MITM Tampered Transcript causes SAS divergence
    let mut mitm_transcript = honest_transcript;
    mitm_transcript[0] ^= 0x01;
    let mitm_sas_num = compute_sas_numeric(&mitm_transcript);
    assert_ne!(
        sas_num_a, mitm_sas_num,
        "MITM tampering induces SAS mismatch"
    );

    let mitm_sas_words = compute_sas_words(&mitm_transcript);
    assert_ne!(sas_words_a, mitm_sas_words);

    // 3. Key Event Log (KEL) Fork Detection
    let root_seq1 = [0x11u8; 32];
    let root_seq2 = [0x22u8; 32];
    let root_seq3 = [0x33u8; 32];
    let forked_root_seq2 = [0xFAu8; 32];

    // Honest advancement: Seq 1 -> Seq 2 -> Seq 3
    assert!(registry
        .audit_key_transition(&peer_hgei, 1, &root_seq1, false)
        .is_ok());
    assert!(registry
        .audit_key_transition(&peer_hgei, 2, &root_seq2, false)
        .is_ok());
    assert!(registry
        .audit_key_transition(&peer_hgei, 3, &root_seq3, false)
        .is_ok());

    // Split-view attack: Adversary advertises conflicting root at sequence 2
    let fork_err = registry
        .audit_key_transition(&peer_hgei, 2, &forked_root_seq2, false)
        .expect_err("historical sequence conflict must trigger KeyForkDetected");
    assert_eq!(fork_err, NamingError::KeyForkDetected);

    // Proof of duplicity flag directly triggers KeyForkDetected
    let duplicity_err = registry
        .audit_key_transition(&peer_hgei, 4, &root_seq3, true)
        .expect_err("explicit duplicity proof must trigger KeyForkDetected");
    assert_eq!(duplicity_err, NamingError::KeyForkDetected);
}

#[test]
fn integration_stage60_entity_claim_wire_codec_and_tamper_matrix() {
    let auth_key = [0x99u8; 32];
    let issuer = HgeiV3::from_inception_bytes(b"hyperii:authority:certifier");
    let subject = HgeiV3::from_inception_bytes(b"hyperii:entity:financial_service");
    let claim_id = [0xDDu8; 32];

    let desc = EntityClaimDescriptor::new_signed(
        claim_id,
        issuer,
        subject,
        TrustLevel::DomainVerified,
        ClaimType::DomainAnchor,
        1_000_000,
        5_000_000,
        b"gateway.hyperii.network",
        456_789,
        &auth_key,
    );

    // 1. Verify exact wire length and magic
    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &NAMING_MAGIC);

    // 2. Decode and verify all fields
    let decoded =
        EntityClaimDescriptor::from_wire_bytes(&wire).expect("wire descriptor decodes cleanly");
    assert_eq!(decoded.claim_id, claim_id);
    assert_eq!(decoded.issuer_hgei, issuer);
    assert_eq!(decoded.subject_hgei, subject);
    assert_eq!(decoded.trust_level, TrustLevel::DomainVerified);
    assert_eq!(decoded.claim_type, ClaimType::DomainAnchor);
    assert_eq!(decoded.inception_hlc, 1_000_000);
    assert_eq!(decoded.expiration_hlc, 5_000_000);
    assert_eq!(decoded.sas_code, 456_789);
    assert_eq!(decoded.auth_mac, desc.auth_mac);
    assert!(decoded.verify_mac(&auth_key));

    // 3. Time validation
    assert!(decoded.validate_claim(3_000_000, &auth_key).is_ok());

    // Inception not reached
    assert_eq!(
        decoded.validate_claim(999_999, &auth_key),
        Err(NamingError::ClaimNotYetValid {
            valid_from: 1_000_000,
            current_hlc: 999_999,
        })
    );

    // Expiration passed
    assert_eq!(
        decoded.validate_claim(5_000_001, &auth_key),
        Err(NamingError::ClaimExpired {
            expired_at: 5_000_000,
            current_hlc: 5_000_001,
        })
    );

    // 4. Length error
    assert_eq!(
        EntityClaimDescriptor::from_wire_bytes(&wire[..191]),
        Err(NamingError::InvalidWireLength {
            expected: 192,
            received: 191
        })
    );

    // 5. Magic error
    let mut bad_magic = wire;
    bad_magic[0] ^= 0x01;
    assert_eq!(
        EntityClaimDescriptor::from_wire_bytes(&bad_magic),
        Err(NamingError::InvalidMagic)
    );

    // 6. Wrong key fails MAC
    let wrong_key = [0x55u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // 7. Comprehensive Bit-Tampering Sweep: Every byte flipped across [4..192] must fail decoding or MAC verification
    for offset in 4..WIRE_LEN {
        let mut tampered = wire;
        tampered[offset] ^= 0x80;
        if let Ok(tampered_decoded) = EntityClaimDescriptor::from_wire_bytes(&tampered) {
            assert!(
                !tampered_decoded.verify_mac(&auth_key),
                "Tampering at byte offset {} must fail MAC verification",
                offset
            );
        }
    }
}
