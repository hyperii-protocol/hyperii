//! HyperII v3.0 Stage 48 Integration Tests: Quantum-Resilient Distributed State Archives & Merkle-Bao Pinning (`ADR-334`)

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::archive::{ArchiveError, ArchiveShardManifest, QuantumResilientArchiveEngine};

#[test]
fn integration_stage48_archive_chunk_extraction_and_merkle_verification() {
    let archive_id = [0x48u8; 32];
    let archiver = HgeiV3([0x77u8; 32]);
    let pq_master_seed = [0x55u8; 32];

    // 10 KiB state payload -> 10 chunks (1024 bytes each)
    let mut payload = Vec::with_capacity(10 * 1024);
    for i in 0..(10 * 1024) {
        payload.push((i % 251) as u8);
    }

    let (mut manifest, chunks) = QuantumResilientArchiveEngine::create_archive(
        archive_id,
        100,
        110,
        &payload,
        archiver,
        3,
        &pq_master_seed,
        1_000_000,
    )
    .expect("archive creation succeeds");

    assert_eq!(chunks.len(), 10);
    assert_eq!(manifest.chunk_count, 10);
    assert_eq!(manifest.total_payload_bytes, 10 * 1024);

    // Verify all 10 chunks individually (random-access O(log N) verification)
    for (i, chunk) in chunks.iter().enumerate() {
        assert_eq!(chunk.chunk_index, i as u32);
        assert_eq!(chunk.data.len(), 1024);
        assert!(QuantumResilientArchiveEngine::verify_chunk(
            &manifest, chunk
        ));
    }

    // Tamper test: corrupt a single byte in chunk 7
    let mut tampered_chunk = chunks[7].clone();
    tampered_chunk.data[512] ^= 0x42;
    assert!(
        !QuantumResilientArchiveEngine::verify_chunk(&manifest, &tampered_chunk),
        "Corrupted chunk must fail Merkle-Bao verification"
    );

    // Pin 4 nodes (meets replication factor 3)
    manifest.pin_node(1).unwrap();
    manifest.pin_node(3).unwrap();
    manifest.pin_node(7).unwrap();
    manifest.pin_node(15).unwrap();

    let audit = QuantumResilientArchiveEngine::audit_archive(&manifest, &chunks, &pq_master_seed)
        .expect("audit succeeds");
    assert!(audit.merkle_integrity_passed);
    assert!(audit.pq_lattice_verified);
    assert_eq!(audit.active_replicas, 4);
    assert!(audit.replication_sufficient);
}

#[test]
fn integration_stage48_pq_lattice_commitment_and_tamper_rejection() {
    let archive_id = [0x49u8; 32];
    let archiver = HgeiV3([0x88u8; 32]);
    let pq_master_seed = [0x66u8; 32];

    let payload = vec![0xABu8; 2048]; // 2 chunks
    let (mut manifest, chunks) = QuantumResilientArchiveEngine::create_archive(
        archive_id,
        200,
        205,
        &payload,
        archiver,
        2,
        &pq_master_seed,
        2_000_000,
    )
    .expect("creation succeeds");

    // Test 192-byte wire codec
    let wire = manifest.to_wire_bytes();
    assert_eq!(wire.len(), ArchiveShardManifest::WIRE_LEN);

    let parsed_manifest =
        ArchiveShardManifest::from_wire_bytes(&wire).expect("decoding wire succeeds");
    assert_eq!(parsed_manifest.archive_id, archive_id);
    assert_eq!(parsed_manifest.chunk_count, 2);

    manifest.pin_node(2).unwrap();
    manifest.pin_node(4).unwrap();

    // Tamper test: Corrupt post-quantum commitment
    let mut tampered_manifest = manifest.clone();
    tampered_manifest.pq_lattice_commitment[0] ^= 0xFF;
    let audit_res =
        QuantumResilientArchiveEngine::audit_archive(&tampered_manifest, &chunks, &pq_master_seed);
    assert_eq!(audit_res, Err(ArchiveError::LatticeCommitmentMismatch));
}

#[test]
fn integration_stage48_distributed_node_pinning_and_quorum_audit() {
    let archive_id = [0x50u8; 32];
    let archiver = HgeiV3([0x99u8; 32]);
    let pq_master_seed = [0x77u8; 32];

    let payload = vec![0x33u8; 1024]; // 1 chunk
    let (mut manifest, chunks) = QuantumResilientArchiveEngine::create_archive(
        archive_id,
        300,
        301,
        &payload,
        archiver,
        3, // Requires 3 replicas
        &pq_master_seed,
        3_000_000,
    )
    .expect("creation succeeds");

    // Pin only 2 nodes (below threshold 3)
    manifest.pin_node(10).unwrap();
    manifest.pin_node(20).unwrap();

    let audit = QuantumResilientArchiveEngine::audit_archive(&manifest, &chunks, &pq_master_seed)
        .expect("audit runs");
    assert!(!audit.replication_sufficient);
    assert_eq!(audit.active_replicas, 2);

    // Pin 3rd node -> replication becomes sufficient
    manifest.pin_node(30).unwrap();
    let audit_re =
        QuantumResilientArchiveEngine::audit_archive(&manifest, &chunks, &pq_master_seed)
            .expect("audit runs");
    assert!(audit_re.replication_sufficient);
    assert_eq!(audit_re.active_replicas, 3);
}
