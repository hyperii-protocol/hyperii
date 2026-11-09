#![forbid(unsafe_code)]

use hyperii_crypto::oblivious_ram::{
    ObliviousRamDescriptor, ObliviousRamEngine, ObliviousRamError, OramPathBucketEntry,
    OramPositionEntry, MAX_OBLIVIOUS_RAM_LATENCY_NS, MAX_ORAM_TREE_HEIGHT,
    MAX_STASH_OCCUPANCY_BLOCKS, MIN_ORAM_TREE_HEIGHT, OBLIVIOUS_RAM_MAGIC, OBLIVIOUS_RAM_WIRE_LEN,
    ORAM_SCHEME_CIRCUIT_COMPACT, ORAM_SCHEME_HIERARCHICAL_RING, ORAM_SCHEME_PATH_BINARY,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage121_oblivious_ram_lifecycle() {
    let controller = HgeiV3([0x91u8; 32]);
    let enclave = HgeiV3([0x92u8; 32]);
    let mut engine =
        ObliviousRamEngine::new(controller, enclave, [0x44u8; 32]).expect("oram engine init");

    let pos_entries: Vec<OramPositionEntry> = (0..8)
        .map(|i| OramPositionEntry {
            logical_block_id: i,
            assigned_leaf_index: 512 + i as u64,
            bucket_nonce_commitment: [(i as u8).wrapping_add(0x11); 32],
        })
        .collect();

    let pos_root = engine
        .execute_step1_initialize_position_map(ORAM_SCHEME_PATH_BINARY, 20, &pos_entries)
        .expect("step 1 position map");

    let path_buckets: Vec<OramPathBucketEntry> = (0..20)
        .map(|lvl| OramPathBucketEntry {
            tree_level: lvl,
            encrypted_bucket_digest: [(lvl as u8).wrapping_add(0x31); 32],
            re_encryption_proof_digest: [(lvl as u8).wrapping_add(0x51); 32],
        })
        .collect();

    let eviction_digest = engine
        .execute_step2_execute_oblivious_path_access(515, 18, &path_buckets)
        .expect("step 2 path access");

    let desc1 = engine
        .execute_step3_evict_stash_and_latch(
            1,
            ORAM_SCHEME_PATH_BINARY,
            20,
            18,
            80,
            pos_root,
            eviction_digest,
        )
        .expect("step 3 evict & latch epoch 1");

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), OBLIVIOUS_RAM_WIRE_LEN);
    assert_eq!(&wire1[0..4], &OBLIVIOUS_RAM_MAGIC);

    let decoded1 = ObliviousRamDescriptor::from_wire_bytes(&wire1).expect("decode epoch 1");
    assert_eq!(decoded1, desc1);
    assert_eq!(decoded1.access_epoch, 1);
    assert_eq!(decoded1.tree_height, 20);
    assert_eq!(decoded1.stash_occupancy_blocks, 18);
    assert_eq!(decoded1.blocks_re_encrypted_count, 80);

    // Advance to epoch 2 under Circuit ORAM and Epoch 3 under Ring ORAM
    let desc2 = engine
        .execute_step3_evict_stash_and_latch(
            2,
            ORAM_SCHEME_CIRCUIT_COMPACT,
            24,
            6,
            96,
            pos_root,
            eviction_digest,
        )
        .expect("epoch 2");
    assert_ne!(
        desc1.post_eviction_state_root,
        desc2.post_eviction_state_root
    );

    let desc3 = engine
        .execute_step3_evict_stash_and_latch(
            3,
            ORAM_SCHEME_HIERARCHICAL_RING,
            24,
            4,
            96,
            pos_root,
            eviction_digest,
        )
        .expect("epoch 3");
    assert_ne!(
        desc2.post_eviction_state_root,
        desc3.post_eviction_state_root
    );
}

#[test]
fn integration_stage121_oblivious_ram_16_point_tamper_matrix() {
    let controller = HgeiV3([0xA1u8; 32]);
    let enclave = HgeiV3([0xA2u8; 32]);
    let mut engine = ObliviousRamEngine::new(controller, enclave, [0x77u8; 32]).unwrap();

    let entries = vec![OramPositionEntry {
        logical_block_id: 1,
        assigned_leaf_index: 42,
        bucket_nonce_commitment: [0x22; 32],
    }];
    let pos_root = engine
        .execute_step1_initialize_position_map(ORAM_SCHEME_PATH_BINARY, 16, &entries)
        .unwrap();

    let buckets = vec![OramPathBucketEntry {
        tree_level: 0,
        encrypted_bucket_digest: [0x33; 32],
        re_encryption_proof_digest: [0x44; 32],
    }];
    let path_digest = engine
        .execute_step2_execute_oblivious_path_access(42, 10, &buckets)
        .unwrap();

    let desc = engine
        .execute_step3_evict_stash_and_latch(
            1,
            ORAM_SCHEME_PATH_BINARY,
            16,
            10,
            64,
            pos_root,
            path_digest,
        )
        .unwrap();
    let baseline = desc.to_wire_bytes();

    // 1. Buffer underflow
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&baseline[..239]),
        Err(ObliviousRamError::BufferUnderflow { .. })
    ));

    // 2. Invalid magic
    let mut t = baseline;
    t[0] ^= 0xFF;
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::InvalidMagic(_))
    ));

    // 3. Invalid version
    let mut t = baseline;
    t[4] = 2;
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::InvalidVersion(2))
    ));

    // 4. Invalid stage flags
    let mut t = baseline;
    t[5] = 0x07;
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::InvalidStageFlags(0x07))
    ));

    // 5. Unsupported ORAM scheme
    let mut t = baseline;
    t[6..8].copy_from_slice(&9u16.to_be_bytes());
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::UnsupportedScheme(9))
    ));

    // 6. Zero access epoch
    let mut t = baseline;
    t[8..12].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::InvalidEpochProgression { .. })
    ));

    // 7. Tree height below minimum
    let mut t = baseline;
    t[12..16].copy_from_slice(&(MIN_ORAM_TREE_HEIGHT - 1).to_be_bytes());
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::InvalidTreeHeight { .. })
    ));

    // 8. Tree height above maximum
    let mut t = baseline;
    t[12..16].copy_from_slice(&(MAX_ORAM_TREE_HEIGHT + 1).to_be_bytes());
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::InvalidTreeHeight { .. })
    ));

    // 9. Stash overflow
    let mut t = baseline;
    t[16..20].copy_from_slice(&(MAX_STASH_OCCUPANCY_BLOCKS + 1).to_be_bytes());
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::StashOverflow { .. })
    ));

    // 10. Zero re-encrypted blocks
    let mut t = baseline;
    t[20..28].copy_from_slice(&0u64.to_be_bytes());
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::ZeroReEncryptedBlocks)
    ));

    // 11. Latency SLO exceeded
    let mut t = baseline;
    t[28..36].copy_from_slice(&(MAX_OBLIVIOUS_RAM_LATENCY_NS + 1).to_be_bytes());
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::LatencySloExceeded { .. })
    ));

    // 12. Identical endpoints
    let mut t = baseline;
    t[68..100].copy_from_slice(&baseline[36..68]);
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::IdenticalEndpoints)
    ));

    // 13. Tampered position map root
    let mut t = baseline;
    t[105] ^= 0x80;
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::MacVerificationFailed)
    ));

    // 14. Tampered path eviction digest
    let mut t = baseline;
    t[140] ^= 0x40;
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::MacVerificationFailed)
    ));

    // 15. Non-zero reserved padding
    let mut t = baseline;
    t[200] = 0x01;
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::InvalidReservedBytes)
    ));

    // 16. Corrupted MAC tag
    let mut t = baseline;
    t[239] ^= 0x01;
    assert!(matches!(
        ObliviousRamDescriptor::from_wire_bytes(&t),
        Err(ObliviousRamError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage121_oblivious_ram_latency_slo_and_regression_enforcement() {
    let controller = HgeiV3([0xB1u8; 32]);
    let enclave = HgeiV3([0xB2u8; 32]);
    let mut engine = ObliviousRamEngine::new(controller, enclave, [0x99u8; 32]).unwrap();

    assert!(matches!(
        engine.execute_step1_initialize_position_map(ORAM_SCHEME_PATH_BINARY, 16, &[]),
        Err(ObliviousRamError::EmptyPositionEntries)
    ));
    assert!(matches!(
        engine.execute_step2_execute_oblivious_path_access(0, 4, &[]),
        Err(ObliviousRamError::EmptyPathBuckets)
    ));
    assert!(matches!(
        engine.execute_step3_evict_stash_and_latch(
            1,
            ORAM_SCHEME_PATH_BINARY,
            16,
            4,
            0,
            [0x11; 32],
            [0x22; 32]
        ),
        Err(ObliviousRamError::ZeroReEncryptedBlocks)
    ));

    let d1 = engine
        .execute_step3_evict_stash_and_latch(
            5,
            ORAM_SCHEME_PATH_BINARY,
            16,
            4,
            32,
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
    assert!(d1.execution_latency_ns <= MAX_OBLIVIOUS_RAM_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_evict_stash_and_latch(
            4,
            ORAM_SCHEME_PATH_BINARY,
            16,
            4,
            32,
            [0x11; 32],
            [0x22; 32]
        ),
        Err(ObliviousRamError::InvalidEpochProgression {
            previous: 5,
            attempted: 4
        })
    ));
}
