#![forbid(unsafe_code)]
//! Integration and 16-Point Tamper Matrix Tests for Stage 125:
//! Cryptographic Synthetic DNA Molecular Archival & Reed-Solomon Codon Fountain Engine (`CONF-107`).

use hyperii_crypto::dna_molecular_storage::{
    DnaMolecularStorageDescriptor, DnaMolecularStorageEngine, DnaMolecularStorageError,
    OligoStrandEntry, SequencingReadClusterEntry, CODON_SCHEME_COMPOSITE_DEGENERATE_BASE,
    CODON_SCHEME_DNA_FOUNTAIN_LUBY, CODON_SCHEME_GOLDMAN_ROTATIONAL,
    CODON_SCHEME_REED_SOLOMON_CRISPR, DNA_MOLECULAR_STORAGE_MAGIC, DNA_MOLECULAR_STORAGE_WIRE_LEN,
    FLAG_ALL_DNA_STORAGE_STAGES, MAX_DNA_STORAGE_LATENCY_NS, MAX_GC_CONTENT_BPS,
    MAX_HOMOPOLYMER_RUN_NT, MIN_GC_CONTENT_BPS, MIN_SEQUENCING_COVERAGE_DEPTH,
};
use hyperii_crypto::HgeiV3;

fn build_strands(count: u32) -> Vec<OligoStrandEntry> {
    (0..count)
        .map(|i| OligoStrandEntry {
            strand_index: i,
            strand_length_nt: 200,
            homopolymer_run_nt: 2 + ((i % 2) as u16),
            gc_content_bps: 4_800 + ((i % 4) as u16) * 100,
            quaternary_payload_digest: [(i as u8).wrapping_add(0x31); 32],
        })
        .collect()
}

fn build_clusters(count: u32) -> Vec<SequencingReadClusterEntry> {
    (0..count)
        .map(|i| SequencingReadClusterEntry {
            cluster_id: i + 1,
            coverage_depth: 20 + (i as u16),
            corrected_indel_errors: (i % 3) as u16,
            ecc_consensus_digest: [(i as u8).wrapping_add(0x71); 32],
        })
        .collect()
}

#[test]
fn integration_stage125_dna_molecular_storage_lifecycle() {
    let synthesizer = HgeiV3([0xA1u8; 32]);
    let vault = HgeiV3([0xA2u8; 32]);
    let mut engine =
        DnaMolecularStorageEngine::new(synthesizer, vault, [0x44u8; 32]).expect("engine init");

    let schemes = [
        CODON_SCHEME_GOLDMAN_ROTATIONAL,
        CODON_SCHEME_DNA_FOUNTAIN_LUBY,
        CODON_SCHEME_REED_SOLOMON_CRISPR,
        CODON_SCHEME_COMPOSITE_DEGENERATE_BASE,
    ];

    for (idx, &scheme) in schemes.iter().enumerate() {
        let epoch = (idx + 1) as u32;
        let strands = build_strands(8);
        let pool_root = engine
            .execute_step1_synthesize_oligo_strands(scheme, &strands)
            .expect("step 1");

        let clusters = build_clusters(4);
        let ecc_digest = engine
            .execute_step2_verify_sequencing_ecc(64, &clusters)
            .expect("step 2");

        let desc = engine
            .execute_step3_latch_molecular_archive_state(
                epoch, scheme, 16_384, 3_276_800, 3, 5_000, 64, pool_root, ecc_digest,
            )
            .expect("step 3");

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), DNA_MOLECULAR_STORAGE_WIRE_LEN);
        assert_eq!(&wire[0..4], &DNA_MOLECULAR_STORAGE_MAGIC);

        let decoded = DnaMolecularStorageDescriptor::from_wire_bytes(&wire).expect("decode");
        assert_eq!(decoded.stage_flags, FLAG_ALL_DNA_STORAGE_STAGES);
        assert_eq!(decoded.codon_scheme, scheme);
        assert_eq!(decoded.archival_epoch, epoch);
        assert_eq!(decoded.oligo_strand_count, 16_384);
        assert_eq!(decoded.payload_base_pairs, 3_276_800);
        assert_eq!(decoded.max_homopolymer_run_nt, 3);
        assert_eq!(decoded.gc_content_bps, 5_000);
        assert_eq!(decoded.reed_solomon_parity_shards, 64);
        assert_eq!(decoded.oligo_pool_merkle_root, pool_root);
        assert_eq!(decoded.sequencing_ecc_digest, ecc_digest);
        assert!(decoded.execution_latency_ns <= MAX_DNA_STORAGE_LATENCY_NS);
    }
}

#[test]
fn integration_stage125_dna_molecular_storage_16_point_tamper_matrix() {
    let synthesizer = HgeiV3([0xB1u8; 32]);
    let vault = HgeiV3([0xB2u8; 32]);
    let mut engine =
        DnaMolecularStorageEngine::new(synthesizer, vault, [0x55u8; 32]).expect("engine init");

    let strands = build_strands(4);
    let pool_root = engine
        .execute_step1_synthesize_oligo_strands(CODON_SCHEME_DNA_FOUNTAIN_LUBY, &strands)
        .expect("step 1");
    let clusters = build_clusters(4);
    let ecc_digest = engine
        .execute_step2_verify_sequencing_ecc(64, &clusters)
        .expect("step 2");
    let desc = engine
        .execute_step3_latch_molecular_archive_state(
            1,
            CODON_SCHEME_DNA_FOUNTAIN_LUBY,
            16_384,
            3_276_800,
            3,
            5_000,
            64,
            pool_root,
            ecc_digest,
        )
        .expect("step 3");

    let valid_wire = desc.to_wire_bytes();

    // 1. Magic corruption
    let mut w1 = valid_wire;
    w1[0] ^= 0xFF;
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w1),
        Err(DnaMolecularStorageError::InvalidMagic(_))
    ));

    // 2. Version corruption
    let mut w2 = valid_wire;
    w2[4] = 99;
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w2),
        Err(DnaMolecularStorageError::UnsupportedVersion(99))
    ));

    // 3. Stage flags incomplete
    let mut w3 = valid_wire;
    w3[5] = 0x07;
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w3),
        Err(DnaMolecularStorageError::InvalidStageFlags(0x07))
    ));

    // 4. Unsupported codon scheme
    let mut w4 = valid_wire;
    w4[6..8].copy_from_slice(&0u16.to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w4),
        Err(DnaMolecularStorageError::UnsupportedCodonScheme(0))
    ));

    // 5. Zero archival epoch
    let mut w5 = valid_wire;
    w5[8..12].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w5),
        Err(DnaMolecularStorageError::InvalidEpochProgression { .. })
    ));

    // 6. Zero oligo strand count
    let mut w6 = valid_wire;
    w6[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w6),
        Err(DnaMolecularStorageError::ZeroOligoStrandCount)
    ));

    // 7. Zero payload base pairs
    let mut w7 = valid_wire;
    w7[16..20].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w7),
        Err(DnaMolecularStorageError::ZeroPayloadBasePairs)
    ));

    // 8. Excessive homopolymer run
    let mut w8 = valid_wire;
    w8[20..22].copy_from_slice(&(MAX_HOMOPOLYMER_RUN_NT + 1).to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w8),
        Err(DnaMolecularStorageError::ExcessiveHomopolymerRun { .. })
    ));

    // 9. Out-of-bounds GC content
    let mut w9 = valid_wire;
    w9[22..24].copy_from_slice(&(MAX_GC_CONTENT_BPS + 100).to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w9),
        Err(DnaMolecularStorageError::OutOfBoundsGcContent { .. })
    ));

    // 10. Zero Reed-Solomon parity shards
    let mut w10 = valid_wire;
    w10[24..28].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w10),
        Err(DnaMolecularStorageError::ZeroReedSolomonParityShards)
    ));

    // 11. Latency SLO exceeded
    let mut w11 = valid_wire;
    w11[28..36].copy_from_slice(&(MAX_DNA_STORAGE_LATENCY_NS + 1).to_be_bytes());
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w11),
        Err(DnaMolecularStorageError::LatencySloExceeded { .. })
    ));

    // 12. Identical endpoints
    let mut w12 = valid_wire;
    w12[68..100].copy_from_slice(&synthesizer.0);
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w12),
        Err(DnaMolecularStorageError::IdenticalEndpoints)
    ));

    // 13. Zero oligo_pool_merkle_root
    let mut w13 = valid_wire;
    w13[100..132].fill(0);
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w13),
        Err(DnaMolecularStorageError::ZeroHashCommitment(_))
    ));

    // 14. Zero post_archival_state_root
    let mut w14 = valid_wire;
    w14[164..196].fill(0);
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w14),
        Err(DnaMolecularStorageError::ZeroHashCommitment(_))
    ));

    // 15. Non-zero reserved bytes
    let mut w15 = valid_wire;
    w15[200] = 0x5A;
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w15),
        Err(DnaMolecularStorageError::InvalidReservedBytes)
    ));

    // 16. MAC bit-flip forgery
    let mut w16 = valid_wire;
    w16[239] ^= 0x01;
    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&w16),
        Err(DnaMolecularStorageError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage125_dna_molecular_storage_latency_slo_and_regression_enforcement() {
    assert!(DnaMolecularStorageEngine::new(
        HgeiV3([0x11u8; 32]),
        HgeiV3([0x11u8; 32]),
        [0x55u8; 32]
    )
    .is_err());

    let mut engine =
        DnaMolecularStorageEngine::new(HgeiV3([0x11u8; 32]), HgeiV3([0x22u8; 32]), [0x55u8; 32])
            .expect("engine init");

    assert!(matches!(
        engine.execute_step1_synthesize_oligo_strands(CODON_SCHEME_DNA_FOUNTAIN_LUBY, &[]),
        Err(DnaMolecularStorageError::EmptyOligoPool)
    ));

    let strands = build_strands(4);
    let mut low_gc_strands = strands.clone();
    low_gc_strands[0].gc_content_bps = MIN_GC_CONTENT_BPS - 10;
    assert!(matches!(
        engine.execute_step1_synthesize_oligo_strands(
            CODON_SCHEME_DNA_FOUNTAIN_LUBY,
            &low_gc_strands
        ),
        Err(DnaMolecularStorageError::OutOfBoundsGcContent { .. })
    ));

    let pool_root = engine
        .execute_step1_synthesize_oligo_strands(CODON_SCHEME_DNA_FOUNTAIN_LUBY, &strands)
        .expect("step 1");

    let mut low_cov_clusters = build_clusters(2);
    low_cov_clusters[1].coverage_depth = MIN_SEQUENCING_COVERAGE_DEPTH - 1;
    assert!(matches!(
        engine.execute_step2_verify_sequencing_ecc(64, &low_cov_clusters),
        Err(DnaMolecularStorageError::InsufficientSequencingCoverage { .. })
    ));

    let clusters = build_clusters(4);
    let ecc_digest = engine
        .execute_step2_verify_sequencing_ecc(64, &clusters)
        .expect("step 2");

    let d1 = engine
        .execute_step3_latch_molecular_archive_state(
            5,
            CODON_SCHEME_DNA_FOUNTAIN_LUBY,
            16_384,
            3_276_800,
            3,
            5_000,
            64,
            pool_root,
            ecc_digest,
        )
        .expect("epoch 5");
    assert!(d1.execution_latency_ns <= MAX_DNA_STORAGE_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_latch_molecular_archive_state(
            4,
            CODON_SCHEME_DNA_FOUNTAIN_LUBY,
            16_384,
            3_276_800,
            3,
            5_000,
            64,
            pool_root,
            ecc_digest,
        ),
        Err(DnaMolecularStorageError::InvalidEpochProgression {
            previous: 5,
            attempted: 4
        })
    ));

    assert!(matches!(
        DnaMolecularStorageDescriptor::from_wire_bytes(&[0u8; 100]),
        Err(DnaMolecularStorageError::InvalidWireLength { .. })
    ));
}
