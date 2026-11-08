#![forbid(unsafe_code)]
//! # Stage 91 Integration Tests: Proof-of-Data-Possession (PDP) & Spacetime Storage Auditing
//!
//! Master Specification Chapter 7, 12, 14, 75; Table 11.4;
//! `CONF-073`, `ADR-012`, `ADR-301`, `ADR-321`, `ADR-334`, `ADR-353`.

use hyperii_crypto::HgeiV3;
use hyperii_hcs::storage_proof::{
    StorageProofDescriptor, StorageProofEngine, StorageProofError, FLAG_ALL_COMPLETED,
    MAX_STORAGE_AUDIT_LATENCY_NS, STORAGE_PROOF_MAGIC, STORAGE_PROOF_WIRE_LEN,
};

#[test]
fn integration_stage91_storage_proof_descriptor_codec_and_tamper_matrix() {
    let mac_key = [0x51u8; 32];
    let provider = HgeiV3([0x13u8; 32]);
    let auditor = HgeiV3([0x23u8; 32]);
    let uuid = [0x33u8; 32];
    let commitment = [0x43u8; 32];
    let beacon_seed = [0x53u8; 32];

    let engine = StorageProofEngine::new();
    let sector_data = vec![0x7Bu8; 512]; // 8 slices of 64 bytes

    let desc = engine
        .run_full_storage_proof(
            provider,
            auditor,
            uuid,
            &sector_data,
            commitment,
            beacon_seed,
            8,
            3,
            1_850_000, // 1.85 ms < 6.0 ms SLO
            &mac_key,
        )
        .expect("Full storage proof walkthrough should succeed");

    let wire = desc.encode();
    assert_eq!(wire.len(), STORAGE_PROOF_WIRE_LEN);
    assert_eq!(&wire[0..4], &STORAGE_PROOF_MAGIC);
    assert_eq!(desc.magic, STORAGE_PROOF_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert_eq!(desc.sector_count, 8);
    assert_eq!(desc.replication_tier, 3);

    let decoded =
        StorageProofDescriptor::decode(&wire).expect("Descriptor decoding should succeed");
    assert_eq!(desc, decoded);
    assert!(decoded.verify_mac(&mac_key).is_ok());

    // 16-point tamper rejection matrix
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 10, 12, 16, 24, 32, 64, 96, 128, 160, 200];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        if let Ok(t_desc) = StorageProofDescriptor::decode(&tampered) {
            assert!(
                t_desc.verify_mac(&mac_key).is_err(),
                "Tampered descriptor at offset {offset} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage91_polynomial_homomorphic_opening_and_spacetime_latch() {
    let engine = StorageProofEngine::new();
    let mac_key = [0x62u8; 32];
    let provider = HgeiV3([0x31u8; 32]);
    let auditor = HgeiV3([0x41u8; 32]);
    let uuid = [0x51u8; 32];
    let commitment = [0x61u8; 32];
    let beacon_seed = [0x71u8; 32];

    // 16 slices of 64 bytes = 1024 bytes
    let mut sector_data = vec![0u8; 1024];
    for (i, b) in sector_data.iter_mut().enumerate() {
        *b = ((i * 17) % 255) as u8;
    }

    let desc = engine
        .run_full_storage_proof(
            provider,
            auditor,
            uuid,
            &sector_data,
            commitment,
            beacon_seed,
            16,
            2,
            2_150_000, // 2.15 ms < 6.0 ms SLO
            &mac_key,
        )
        .expect("Multi-sector storage audit should succeed");

    assert_eq!(desc.sector_count, 16);
    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert!(desc.verify_mac(&mac_key).is_ok());

    // Direct step 1 verification
    let (challenge, slice_idx) = engine
        .execute_step1_sector_challenge_generation(&beacon_seed, 16)
        .expect("Challenge derivation should succeed");
    assert_eq!(desc.challenged_slice_index, slice_idx);
    assert_eq!(desc.spacetime_challenge_digest, challenge);

    // Direct step 2 verification
    let opening = engine
        .execute_step2_polynomial_homomorphic_opening(&sector_data, slice_idx, &challenge)
        .expect("Homomorphic opening should succeed");
    assert_ne!(opening, [0u8; 32]);

    // Direct step 3 verification
    let latched = engine
        .execute_step3_storage_audit_latch(&commitment, &opening)
        .expect("Spacetime latch should succeed");
    assert!(latched);
}

#[test]
fn integration_stage91_tamper_corruption_and_latency_slo_enforcement() {
    let engine = StorageProofEngine::new();
    let mac_key = [0x73u8; 32];
    let provider = HgeiV3([0x51u8; 32]);
    let auditor = HgeiV3([0x61u8; 32]);
    let uuid = [0x71u8; 32];
    let commitment = [0x81u8; 32];
    let beacon_seed = [0x91u8; 32];
    let sector_data = vec![0x33u8; 256]; // 4 slices

    // 1. Invalid sector count 0
    let res_count = engine.execute_step1_sector_challenge_generation(&beacon_seed, 0);
    assert_eq!(
        res_count,
        Err(StorageProofError::InvalidSectorCount { count: 0 })
    );

    // 2. Slice index beyond available sector data
    let short_sector = vec![0x11u8; 64];
    let res_bounds =
        engine.execute_step2_polynomial_homomorphic_opening(&short_sector, 10, &commitment);
    assert!(matches!(
        res_bounds,
        Err(StorageProofError::ChallengedSliceOutOfBounds { .. })
    ));

    // 3. All-zero commitments rejected during latch
    let res_latch = engine.execute_step3_storage_audit_latch(&[0u8; 32], &[0x11u8; 32]);
    assert_eq!(res_latch, Err(StorageProofError::HomomorphicOpeningFailed));

    // 4. Latency SLO bound violation rejected (> 6.0 ms)
    let res_slo = engine.run_full_storage_proof(
        provider,
        auditor,
        uuid,
        &sector_data,
        commitment,
        beacon_seed,
        4,
        1,
        6_800_000, // 6.8 ms > 6.0 ms SLO
        &mac_key,
    );
    assert_eq!(
        res_slo,
        Err(StorageProofError::StorageAuditLatencySloViolated {
            latency_ns: 6_800_000,
            max_ns: MAX_STORAGE_AUDIT_LATENCY_NS,
        })
    );
}
