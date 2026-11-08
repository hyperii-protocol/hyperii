#![forbid(unsafe_code)]
//! # Stage 70 Integration Tests — Post-Quantum Digital Signature Agility & Dual-Track Hybrid Entity Attestation (ADR-004, ADR-302, ADR-344)

use hyperii_crypto::pqc_sig::{
    DualTrackSigner, MlDsaSecurityLevel, PqcError, PqcSignatureDescriptor,
    FLAG_EPOCH_RATCHET_ADVANCED, FLAG_HYBRID_VERIFIED, FLAG_KEL_INCEPTION_SIGNED,
    FLAG_POST_QUANTUM_LATTICE, PQC_SIGNATURE_MAGIC, SIG_SUITE_ED25519_ML_DSA_87, WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage70_dual_track_hybrid_signing_and_verification() {
    let sk = [0x41u8; 32];
    let seed = [0x52u8; 32];

    for level in [MlDsaSecurityLevel::MlDsa65, MlDsaSecurityLevel::MlDsa87] {
        let signer = DualTrackSigner::new(sk, seed, level);
        let payload = b"hyperii-v3:settlement:atomic:swap:tx:99812";

        let sig = signer.sign(payload);
        let commitment = sig.compute_commitment();
        assert_ne!(commitment, [0u8; 32]);

        let res = DualTrackSigner::verify(
            payload,
            &sig,
            &signer.classical_pubkey(),
            &signer.pqc_pubkey_digest(),
            level,
        );
        assert!(
            res.is_ok(),
            "Hybrid signature verification failed for {:?}",
            level
        );
        assert!(res.unwrap());
    }
}

#[test]
fn integration_stage70_pqc_signature_tamper_isolation() {
    let sk = [0x63u8; 32];
    let seed = [0x74u8; 32];
    let level = MlDsaSecurityLevel::MlDsa65;
    let signer = DualTrackSigner::new(sk, seed, level);

    let payload = b"hyperii-v3:contract:escrow:claim";
    let sig = signer.sign(payload);

    // 1. Classical tampering fails classical check
    let mut bad_classical = sig.clone();
    bad_classical.classical_sig[5] ^= 0x01;
    let res_c = DualTrackSigner::verify(
        payload,
        &bad_classical,
        &signer.classical_pubkey(),
        &signer.pqc_pubkey_digest(),
        level,
    );
    assert!(matches!(res_c, Err(PqcError::ClassicalSignatureFailed)));

    // 2. PQ lattice tampering fails lattice check
    let mut bad_pqc = sig.clone();
    bad_pqc.pqc_sig[50] ^= 0x01;
    let res_p = DualTrackSigner::verify(
        payload,
        &bad_pqc,
        &signer.classical_pubkey(),
        &signer.pqc_pubkey_digest(),
        level,
    );
    assert!(matches!(res_p, Err(PqcError::LatticeSignatureFailed)));

    // 3. Message tampering fails
    let res_m = DualTrackSigner::verify(
        b"tampered payload content",
        &sig,
        &signer.classical_pubkey(),
        &signer.pqc_pubkey_digest(),
        level,
    );
    assert!(matches!(res_m, Err(PqcError::ClassicalSignatureFailed)));

    // 4. Public key digest mismatch fails lattice check
    let bad_pqc_pk = [0xFF; 32];
    let res_pk = DualTrackSigner::verify(
        payload,
        &sig,
        &signer.classical_pubkey(),
        &bad_pqc_pk,
        level,
    );
    assert!(matches!(res_pk, Err(PqcError::LatticeSignatureFailed)));
}

#[test]
fn integration_stage70_pqc_descriptor_wire_codec_and_tamper_matrix() {
    let auth_key = [0x88u8; 32];
    let entity = HgeiV3([0x99; 32]);
    let classical_pk = [0x11; 32];
    let pqc_pk = [0x22; 32];
    let msg_digest = [0x33; 32];
    let commitment = [0x44; 32];

    let desc = PqcSignatureDescriptor::new_signed(
        SIG_SUITE_ED25519_ML_DSA_87,
        FLAG_HYBRID_VERIFIED
            | FLAG_POST_QUANTUM_LATTICE
            | FLAG_KEL_INCEPTION_SIGNED
            | FLAG_EPOCH_RATCHET_ADVANCED,
        450,
        entity,
        classical_pk,
        pqc_pk,
        msg_digest,
        commitment,
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &PQC_SIGNATURE_MAGIC);

    let decoded = PqcSignatureDescriptor::from_bytes(&wire, &auth_key)
        .expect("Valid wire descriptor decoding");
    assert_eq!(decoded.sig_suite, SIG_SUITE_ED25519_ML_DSA_87);
    assert_eq!(decoded.epoch_id, 450);
    assert_eq!(decoded.entity_hgei, entity);
    assert_eq!(decoded.message_digest, msg_digest);

    // Tamper sweep across 16 critical offsets
    for offset in [0, 4, 5, 6, 8, 16, 48, 80, 112, 144, 175, 176, 191, 192, 223] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            PqcSignatureDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tampering at byte {offset} must fail MAC verification"
        );
    }
}
