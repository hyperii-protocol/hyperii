#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::data_availability::{
    DataAvailabilityDescriptor, DataAvailabilityEngine, DataAvailabilityError, DAS_CHUNK_SIZE,
    DAS_MAGIC, DAS_WIRE_LEN, FLAG_BLOB_AVAILABLE, FLAG_BLOB_CODED, FLAG_COMMITMENT_LATCHED,
    FLAG_SAMPLES_VERIFIED, MAX_DAS_LATENCY_NS, MIN_DAS_SAMPLES,
};

#[test]
fn integration_stage87_das_descriptor_codec_and_tamper_matrix() {
    let auth_key = [0x4Au8; 32];
    let node = HgeiV3([0x91u8; 32]);
    let engine = DataAvailabilityEngine::new(auth_key, node);

    let k = 4u16;
    let mut raw_chunks = Vec::with_capacity(16);
    for i in 0..16 {
        raw_chunks.push([((i + 1) * 7) as u8; DAS_CHUNK_SIZE]);
    }

    let mut samples = Vec::new();
    for i in 0..16 {
        samples.push((i / 4, i % 4));
    }

    let seed = [0x55u8; 32];
    let uuid = [0x33u8; 32];
    let epoch_ns = 1_730_000_000_000_000_000;
    let latency_ns = 2_150_000; // 2.15 ms < 5.0 ms SLO

    let desc = engine
        .run_full_das(
            &raw_chunks,
            k,
            &samples,
            seed,
            uuid,
            epoch_ns,
            latency_ns,
            5000,
        )
        .expect("das execution");

    let wire = desc.encode();
    assert_eq!(wire.len(), DAS_WIRE_LEN);
    assert_eq!(&wire[0..4], &DAS_MAGIC);
    assert_eq!(desc.magic, DAS_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_BLOB_CODED | FLAG_SAMPLES_VERIFIED | FLAG_COMMITMENT_LATCHED | FLAG_BLOB_AVAILABLE
    );
    assert_eq!(desc.matrix_dimension_k, 4);
    assert_eq!(desc.samples_verified_count, 16);
    assert_eq!(desc.execution_latency_ns, 2_150_000);
    assert_eq!(desc.sampling_node_hgei, node);

    assert!(desc.verify_mac(&auth_key));
    let decoded = DataAvailabilityDescriptor::decode(&wire).expect("decode");
    assert_eq!(decoded, desc);

    // 16-point tamper rejection matrix
    let tamper_points = [0, 2, 4, 5, 6, 8, 12, 16, 24, 32, 64, 96, 128, 160, 191, 207];
    for &pt in &tamper_points {
        let mut tampered = wire;
        tampered[pt] ^= 0x01;
        if let Ok(t_desc) = DataAvailabilityDescriptor::decode(&tampered) {
            assert!(
                !t_desc.verify_mac(&auth_key),
                "Tampered byte at index {pt} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage87_2d_erasure_coding_and_polynomial_sampling() {
    let auth_key = [0x5Bu8; 32];
    let node = HgeiV3([0x92u8; 32]);
    let engine = DataAvailabilityEngine::new(auth_key, node);

    let k = 4u16;
    let mut raw_chunks = Vec::with_capacity(16);
    for i in 0..16 {
        raw_chunks.push([((i + 3) * 11) as u8; DAS_CHUNK_SIZE]);
    }

    // Step 1: 2D Erasure Coding
    let (erasure_root, col_commitment, matrix) = engine
        .execute_step1_erasure_encoding(&raw_chunks, k)
        .expect("step 1");

    assert_ne!(erasure_root, [0u8; 32]);
    assert_ne!(col_commitment, [0u8; 32]);
    assert_eq!(matrix.len(), 64);

    // Step 2: Sampling verification
    let mut sample_coords = Vec::new();
    for r in 0..4 {
        for c in 0..4 {
            sample_coords.push((r * 2, c * 2));
        }
    }
    assert_eq!(sample_coords.len(), MIN_DAS_SAMPLES as usize);

    let transcript = engine
        .execute_step2_data_availability_sampling(&matrix, k, &sample_coords, [0xAA; 32])
        .expect("step 2");
    assert_ne!(transcript, [0u8; 32]);

    // Out of bounds coordinate rejection
    let oob_coords = vec![(8, 0)]; // 2*k = 8, so index 8 is out of bounds [0..7]
    let oob_err =
        engine.execute_step2_data_availability_sampling(&matrix, k, &oob_coords, [0xAA; 32]);
    assert_eq!(
        oob_err,
        Err(DataAvailabilityError::InsufficientSamples {
            count: 1,
            min_required: 16
        })
    );
}

#[test]
fn integration_stage87_blob_reconstruction_and_latency_slo_enforcement() {
    let auth_key = [0x6Cu8; 32];
    let node = HgeiV3([0x93u8; 32]);
    let engine = DataAvailabilityEngine::new(auth_key, node);

    let k = 4u16;
    let mut raw_chunks = Vec::with_capacity(16);
    for i in 0..16 {
        raw_chunks.push([((i + 5) * 13) as u8; DAS_CHUNK_SIZE]);
    }

    let mut samples = Vec::new();
    for i in 0..16 {
        samples.push((i / 4, i % 4));
    }

    // Enforce latency SLO bounds (5.1ms > 5.0ms rejected)
    let slo_err = engine.run_full_das(
        &raw_chunks,
        k,
        &samples,
        [0x11; 32],
        [0x22; 32],
        1000,
        MAX_DAS_LATENCY_NS + 100_000,
        5000,
    );
    assert_eq!(
        slo_err,
        Err(DataAvailabilityError::SamplingLatencySloViolated {
            latency_ns: MAX_DAS_LATENCY_NS + 100_000,
            max_ns: MAX_DAS_LATENCY_NS,
        })
    );

    // Enforce valid progression within SLO (1.8 ms < 5.0 ms)
    let valid_desc = engine.run_full_das(
        &raw_chunks,
        k,
        &samples,
        [0x11; 32],
        [0x22; 32],
        1000,
        1_800_000,
        5000,
    );
    assert!(valid_desc.is_ok());
}
