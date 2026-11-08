#![forbid(unsafe_code)]
//! # Stage 84 Integration Tests: Quantum-Safe Identity Migration & Key Rotation Orchestration
//!
//! Master Specification Chapter 2, 4, 9, 15; Table 11.4;
//! `CONF-066`, `ADR-002`, `ADR-003`, `ADR-004`, `ADR-302`, `ADR-304`, `ADR-330`, `ADR-344`.

use hyperii_crypto::quantum_migration::{
    QuantumMigrationDescriptor, QuantumMigrationEngine, FLAG_ANTI_ROLLBACK_LATCHED,
    FLAG_DUAL_SIGNED_ROTATION, FLAG_KEL_CHAIN_VALIDATED, FLAG_MIGRATION_CERTIFIED,
    PQC_LEVEL_ML_DSA_44, PQC_LEVEL_ML_DSA_65, PQC_LEVEL_ML_DSA_87, QUANTUM_MIGRATION_MAGIC,
    WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage84_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x64u8; 32];
    let classical = HgeiV3([0x14u8; 32]);
    let pqc = HgeiV3([0x24u8; 32]);
    let engine = QuantumMigrationEngine::new(auth_key, classical, pqc);

    let session_id = [0x88u8; 16];
    let desc = engine
        .run_full_quantum_migration(
            PQC_LEVEL_ML_DSA_65,
            10,
            2002,
            2001,
            1_720_000_000_000_000_000,
            session_id,
        )
        .expect("migration walkthrough succeeds");

    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &QUANTUM_MIGRATION_MAGIC);
    assert_eq!(wire[4], 1);
    assert_eq!(
        wire[5],
        FLAG_DUAL_SIGNED_ROTATION
            | FLAG_KEL_CHAIN_VALIDATED
            | FLAG_ANTI_ROLLBACK_LATCHED
            | FLAG_MIGRATION_CERTIFIED
    );
    assert_eq!(desc.target_pqc_security_level, 65);
    assert_eq!(desc.kel_sequence_number, 10);
    assert_eq!(desc.ratchet_counter, 2002);
    assert_eq!(desc.migration_session_id, session_id);

    let decoded = QuantumMigrationDescriptor::decode(&wire).expect("decoding succeeds");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // Wrong auth key must fail verification
    let wrong_key = [0x65u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // 16-point tamper rejection matrix
    let tamper_indices = [0, 3, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 192, 207];
    for &idx in &tamper_indices {
        let mut tampered = wire;
        tampered[idx] ^= 0x64;
        if idx <= 4 {
            assert!(QuantumMigrationDescriptor::decode(&tampered).is_err());
        } else {
            let t_desc = QuantumMigrationDescriptor::decode(&tampered).expect("wire matches");
            assert!(!t_desc.verify_mac(&auth_key));
        }
    }
}

#[test]
fn integration_stage84_dual_signed_pqc_identity_rotation_levels() {
    let auth_key = [0x66u8; 32];
    let classical = HgeiV3([0x34u8; 32]);
    let pqc = HgeiV3([0x44u8; 32]);
    let engine = QuantumMigrationEngine::new(auth_key, classical, pqc);

    // Verify all 3 supported NIST FIPS 204 PQC levels
    let proof44 = engine
        .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_44)
        .expect("ML-DSA-44 rotation proof");
    let proof65 = engine
        .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_65)
        .expect("ML-DSA-65 rotation proof");
    let proof87 = engine
        .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_87)
        .expect("ML-DSA-87 rotation proof");

    assert_ne!(proof44, proof65);
    assert_ne!(proof65, proof87);

    // Unsupported security level
    assert!(engine.execute_step1_dual_signed_rotation_proof(50).is_err());

    // Identical identity rotation must fail
    let invalid_engine = QuantumMigrationEngine::new(auth_key, classical, classical);
    assert!(invalid_engine
        .execute_step1_dual_signed_rotation_proof(PQC_LEVEL_ML_DSA_65)
        .is_err());
}

#[test]
fn integration_stage84_anti_rollback_ratchet_and_kel_chaining() {
    let auth_key = [0x67u8; 32];
    let classical = HgeiV3([0x54u8; 32]);
    let pqc = HgeiV3([0x64u8; 32]);
    let engine = QuantumMigrationEngine::new(auth_key, classical, pqc);

    let dummy_proof = [0xAAu8; 32];

    // Step 2: KEL chaining valid progression
    let kel1 = engine
        .execute_step2_kel_event_chaining(1, dummy_proof)
        .expect("seq 1 ok");
    let kel2 = engine
        .execute_step2_kel_event_chaining(2, dummy_proof)
        .expect("seq 2 ok");
    assert_ne!(kel1, kel2);

    // Sequence regression to 0 must fail
    assert!(engine
        .execute_step2_kel_event_chaining(0, dummy_proof)
        .is_err());

    // Step 3: Anti-rollback monotonic advance
    let root = engine
        .execute_step3_anti_rollback_validation(5000, 4999)
        .expect("ratchet advance ok");
    assert_ne!(root, [0u8; 32]);

    // Rollback or equality must fail
    assert!(engine
        .execute_step3_anti_rollback_validation(5000, 5000)
        .is_err());
    assert!(engine
        .execute_step3_anti_rollback_validation(4998, 4999)
        .is_err());
}
