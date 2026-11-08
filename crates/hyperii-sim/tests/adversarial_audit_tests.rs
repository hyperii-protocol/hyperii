#![forbid(unsafe_code)]
//! # Stage 82 Integration Tests: Autonomous Threat Emulation & STRIDE Penetration Certification
//!
//! Master Specification Chapter 3 (Adversaries A1..A8), Chapter 12; Table 11.4;
//! `CONF-064`, `ADR-003`, `ADR-012`, `ADR-014`, `ADR-301`, `ADR-303`, `ADR-308`, `ADR-310`,
//! `ADR-315`, `ADR-322`, `ADR-330`, `ADR-338`, `ADR-344`.

use hyperii_crypto::HgeiV3;
use hyperii_sim::adversarial_audit::{
    AdversarialSecurityAuditDescriptor, AdversarialThreatEngine, ADVERSARY_A1_MITM_REPLAY,
    ADVERSARY_A2_BYZANTINE_PEER, ADVERSARY_A3_SYBIL_DDOS, ADVERSARY_A4_PROMPT_INJECTION,
    ADVERSARY_A5_STATE_ROLLBACK, ADVERSARY_A6_TIMING_PROBE, ADVERSARY_A7_SUPPLY_CHAIN_AST,
    ADVERSARY_A8_PARTITION_ECLIPSE, ALL_ADVERSARIES_MASK, ALL_STRIDE_CATEGORIES_MASK,
    FLAG_ADVERSARY_SUITE_A1_A8_TESTED, FLAG_ALL_ATTACKS_MITIGATED,
    FLAG_SECURITY_CERTIFICATE_SIGNED, FLAG_STRIDE_PENETRATION_PASSED, SECURITY_AUDIT_MAGIC,
    STRIDE_CATEGORY_COUNT, STRIDE_DENIAL_OF_SERVICE, STRIDE_ELEVATION_OF_PRIVILEGE,
    STRIDE_INFO_DISCLOSURE, STRIDE_REPUDIATION, STRIDE_SPOOFING, STRIDE_TAMPERING, WIRE_LEN,
};

#[test]
fn integration_stage82_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x44u8; 32];
    let auditor = HgeiV3([0x66u8; 32]);
    let target = HgeiV3([0x88u8; 32]);
    let engine = AdversarialThreatEngine::new(auth_key, auditor, target);

    let run_id = [0x33u8; 16];
    let desc = engine
        .run_full_adversarial_security_audit(
            ALL_ADVERSARIES_MASK,
            ALL_STRIDE_CATEGORIES_MASK,
            10_000,
            run_id,
        )
        .expect("security audit passes");

    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &SECURITY_AUDIT_MAGIC);
    assert_eq!(wire[4], 1);
    assert_eq!(
        wire[5],
        FLAG_ADVERSARY_SUITE_A1_A8_TESTED
            | FLAG_ALL_ATTACKS_MITIGATED
            | FLAG_STRIDE_PENETRATION_PASSED
            | FLAG_SECURITY_CERTIFICATE_SIGNED
    );
    assert_eq!(desc.tested_adversary_bitmask, ALL_ADVERSARIES_MASK);
    assert_eq!(desc.stride_categories_covered, 6);
    assert_eq!(desc.attacks_launched_count, 80_000);
    assert_eq!(desc.attacks_mitigated_count, 80_000);
    assert_eq!(desc.audit_run_id, run_id);

    let decoded = AdversarialSecurityAuditDescriptor::decode(&wire).expect("decode ok");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // Wrong auth key must fail verification
    let wrong_key = [0x45u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // 16-point tamper rejection matrix
    let tamper_indices = [0, 3, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 207];
    for &idx in &tamper_indices {
        let mut tampered = wire;
        tampered[idx] ^= 0xA5;
        if idx <= 4 {
            assert!(AdversarialSecurityAuditDescriptor::decode(&tampered).is_err());
        } else {
            let t_desc = AdversarialSecurityAuditDescriptor::decode(&tampered).expect("decode ok");
            assert!(!t_desc.verify_mac(&auth_key));
        }
    }
}

#[test]
fn integration_stage82_adversary_threat_matrix_emulation_and_mitigation() {
    let auth_key = [0x55u8; 32];
    let auditor = HgeiV3([0x77u8; 32]);
    let target = HgeiV3([0x99u8; 32]);
    let engine = AdversarialThreatEngine::new(auth_key, auditor, target);

    // Verify adversary bitmask composition
    let expected_adversaries = ADVERSARY_A1_MITM_REPLAY
        | ADVERSARY_A2_BYZANTINE_PEER
        | ADVERSARY_A3_SYBIL_DDOS
        | ADVERSARY_A4_PROMPT_INJECTION
        | ADVERSARY_A5_STATE_ROLLBACK
        | ADVERSARY_A6_TIMING_PROBE
        | ADVERSARY_A7_SUPPLY_CHAIN_AST
        | ADVERSARY_A8_PARTITION_ECLIPSE;
    assert_eq!(ALL_ADVERSARIES_MASK, expected_adversaries);

    // Test successful execution with all 8 adversary threat models
    let (probe_digest, launched, mitigated) = engine
        .execute_step1_adversary_threat_matrix(ALL_ADVERSARIES_MASK, 12_500)
        .expect("all adversaries mitigated");
    assert_ne!(probe_digest, [0u8; 32]);
    assert_eq!(launched, 100_000);
    assert_eq!(mitigated, 100_000);

    // Missing A4 (Prompt Injection) must fail
    let missing_a4 = ALL_ADVERSARIES_MASK & !ADVERSARY_A4_PROMPT_INJECTION;
    assert!(engine
        .execute_step1_adversary_threat_matrix(missing_a4, 12_500)
        .is_err());

    // Missing A7 (Supply Chain AST) must fail
    let missing_a7 = ALL_ADVERSARIES_MASK & !ADVERSARY_A7_SUPPLY_CHAIN_AST;
    assert!(engine
        .execute_step1_adversary_threat_matrix(missing_a7, 12_500)
        .is_err());
}

#[test]
fn integration_stage82_stride_penetration_and_redteam_synthesis() {
    let auth_key = [0x66u8; 32];
    let auditor = HgeiV3([0x88u8; 32]);
    let target = HgeiV3([0xAAu8; 32]);
    let engine = AdversarialThreatEngine::new(auth_key, auditor, target);

    // Verify STRIDE category composition
    let expected_stride = STRIDE_SPOOFING
        | STRIDE_TAMPERING
        | STRIDE_REPUDIATION
        | STRIDE_INFO_DISCLOSURE
        | STRIDE_DENIAL_OF_SERVICE
        | STRIDE_ELEVATION_OF_PRIVILEGE;
    assert_eq!(ALL_STRIDE_CATEGORIES_MASK, expected_stride);
    assert_eq!(STRIDE_CATEGORY_COUNT, 6);

    // Test full STRIDE penetration coverage
    let (stride_digest, covered_count) = engine
        .execute_step2_stride_penetration_certification(ALL_STRIDE_CATEGORIES_MASK)
        .expect("stride penetration certified");
    assert_ne!(stride_digest, [0u8; 32]);
    assert_eq!(covered_count, 6);

    // Missing Spoofing must fail
    let missing_spoofing = ALL_STRIDE_CATEGORIES_MASK & !STRIDE_SPOOFING;
    assert!(engine
        .execute_step2_stride_penetration_certification(missing_spoofing)
        .is_err());

    // Step 3: Redteam synthesis
    let run_id = [0xFEu8; 16];
    let probe_digest = [0xD1u8; 32];
    let findings_root =
        engine.execute_step3_autonomous_redteam_synthesis(run_id, probe_digest, stride_digest);
    assert_ne!(findings_root, [0u8; 32]);
}
