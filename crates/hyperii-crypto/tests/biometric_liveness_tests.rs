#![forbid(unsafe_code)]
//! Integration and 16-Point Tamper Matrix Tests for Stage 127:
//! Zero-Knowledge Homomorphic Biometric Template & Continuous Hardware Liveness Attestation Engine (`CONF-109`).

use hyperii_crypto::biometric_liveness::{
    BiometricFeatureShardEntry, BiometricLivenessDescriptor, BiometricLivenessEngine,
    BiometricLivenessError, PadLivenessProbeEntry, BIOMETRIC_LIVENESS_MAGIC,
    BIOMETRIC_LIVENESS_WIRE_LEN, FLAG_ALL_BIOMETRIC_LIVENESS_STAGES,
    MAX_BIOMETRIC_LIVENESS_LATENCY_NS, MAX_HAMMING_DISTANCE_PERMILLE,
    MAX_PAD_LIVENESS_SCORE_PERMILLE, MAX_PHYSIOLOGICAL_PULSE_BPM, MIN_CANCELABLE_HELPER_BITS,
    MIN_PAD_LIVENESS_SCORE_PERMILLE, MIN_PHYSIOLOGICAL_PULSE_BPM,
    MODALITY_FINGERPRINT_MINUTIAE_LATTICE, MODALITY_IRIS_GABOR_PHASE,
    MODALITY_MULTIMODAL_FUSION_BIOHASH, MODALITY_PALM_VEIN_NIR,
};
use hyperii_crypto::HgeiV3;

fn build_shards(count: u32) -> Vec<BiometricFeatureShardEntry> {
    (0..count)
        .map(|i| BiometricFeatureShardEntry {
            shard_index: i,
            helper_entropy_bits: 256 + (i % 2) * 128,
            hamming_distance_permille: 180 + ((i % 4) as u16) * 10,
            cancelable_syndrome_digest: [(i as u8).wrapping_add(0x31); 32],
        })
        .collect()
}

fn build_probes(count: u32) -> Vec<PadLivenessProbeEntry> {
    (0..count)
        .map(|i| PadLivenessProbeEntry {
            probe_index: i,
            pad_score_permille: 985 + ((i % 3) as u16) * 5,
            pulse_rate_bpm: 68 + (i % 5) * 2,
            zk_liveness_proof_digest: [(i as u8).wrapping_add(0x61); 32],
        })
        .collect()
}

#[test]
fn integration_stage127_biometric_liveness_lifecycle() {
    let sensor = HgeiV3([0xB1u8; 32]);
    let verifier = HgeiV3([0xB2u8; 32]);
    let mut engine =
        BiometricLivenessEngine::new(sensor, verifier, [0x44u8; 32]).expect("engine init");

    let modalities = [
        MODALITY_IRIS_GABOR_PHASE,
        MODALITY_PALM_VEIN_NIR,
        MODALITY_FINGERPRINT_MINUTIAE_LATTICE,
        MODALITY_MULTIMODAL_FUSION_BIOHASH,
    ];

    for (idx, &modality) in modalities.iter().enumerate() {
        let epoch = (idx + 1) as u32;
        let shards = build_shards(8);
        let biohash_root = engine
            .execute_step1_extract_cancelable_biohash(modality, &shards)
            .expect("step 1 biohash");

        let probes = build_probes(4);
        let pad_digest = engine
            .execute_step2_verify_pad_liveness_challenge(&probes)
            .expect("step 2 pad liveness");

        let desc = engine
            .execute_step3_latch_biometric_attestation_state(
                epoch,
                modality,
                16,
                256,
                190,
                990,
                72,
                biohash_root,
                pad_digest,
            )
            .expect("step 3 latch");

        assert_eq!(desc.magic, BIOMETRIC_LIVENESS_MAGIC);
        assert_eq!(desc.stage_flags, FLAG_ALL_BIOMETRIC_LIVENESS_STAGES);
        assert_eq!(desc.biometric_modality, modality);
        assert_eq!(desc.attestation_epoch, epoch);
        assert_eq!(desc.feature_shard_count, 16);
        assert_eq!(desc.cancelable_helper_bits, 256);
        assert_eq!(desc.hamming_distance_permille, 190);
        assert_eq!(desc.pad_liveness_score_permille, 990);
        assert_eq!(desc.physiological_pulse_bpm, 72);
        assert!(desc.execution_latency_ns <= MAX_BIOMETRIC_LIVENESS_LATENCY_NS);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), BIOMETRIC_LIVENESS_WIRE_LEN);
        let decoded = BiometricLivenessDescriptor::from_wire_bytes(&wire).expect("decode");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac().is_ok());
    }
}

#[test]
fn integration_stage127_biometric_liveness_16_point_tamper_matrix() {
    let sensor = HgeiV3([0xB3u8; 32]);
    let verifier = HgeiV3([0xB4u8; 32]);
    let mut engine =
        BiometricLivenessEngine::new(sensor, verifier, [0x55u8; 32]).expect("engine init");

    let biohash_root = engine
        .execute_step1_extract_cancelable_biohash(MODALITY_IRIS_GABOR_PHASE, &build_shards(6))
        .expect("step 1");
    let pad_digest = engine
        .execute_step2_verify_pad_liveness_challenge(&build_probes(3))
        .expect("step 2");
    let desc = engine
        .execute_step3_latch_biometric_attestation_state(
            1,
            MODALITY_IRIS_GABOR_PHASE,
            16,
            256,
            188,
            990,
            72,
            biohash_root,
            pad_digest,
        )
        .expect("step 3");

    let valid_wire = desc.to_wire_bytes();

    // 1. Magic byte tamper [0]
    let mut t = valid_wire;
    t[0] ^= 0x01;
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::InvalidMagic(_))
    ));

    // 2. Version tamper [4]
    let mut t = valid_wire;
    t[4] = 99;
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::UnsupportedVersion(99))
    ));

    // 3. Stage flags tamper [5]
    let mut t = valid_wire;
    t[5] = 0x03;
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::InvalidStageFlags(0x03))
    ));

    // 4. Unsupported biometric modality [6..8]
    let mut t = valid_wire;
    t[6..8].copy_from_slice(&0u16.to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::UnsupportedBiometricModality(0))
    ));

    // 5. Zero attestation epoch [8..12]
    let mut t = valid_wire;
    t[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::InvalidEpochProgression { .. })
    ));

    // 6. Zero feature shard count [12..16]
    let mut t = valid_wire;
    t[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::ZeroFeatureShardCount)
    ));

    // 7. Insufficient cancelable helper entropy [16..20]
    let mut t = valid_wire;
    t[16..20].copy_from_slice(&(MIN_CANCELABLE_HELPER_BITS - 1).to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::InsufficientHelperEntropy { .. })
    ));

    // 8. Excessive Hamming distance [20..22]
    let mut t = valid_wire;
    t[20..22].copy_from_slice(&(MAX_HAMMING_DISTANCE_PERMILLE + 1).to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::ExcessiveHammingDistance { .. })
    ));

    // 9. Low PAD liveness score [22..24]
    let mut t = valid_wire;
    t[22..24].copy_from_slice(&(MIN_PAD_LIVENESS_SCORE_PERMILLE - 1).to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::InsufficientPadLivenessScore { .. })
    ));

    // 10. High PAD liveness score [22..24]
    let mut t = valid_wire;
    t[22..24].copy_from_slice(&(MAX_PAD_LIVENESS_SCORE_PERMILLE + 1).to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::InsufficientPadLivenessScore { .. })
    ));

    // 11. Low physiological pulse [24..28]
    let mut t = valid_wire;
    t[24..28].copy_from_slice(&(MIN_PHYSIOLOGICAL_PULSE_BPM - 1).to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::OutOfBoundsPhysiologicalPulse { .. })
    ));

    // 12. High physiological pulse [24..28]
    let mut t = valid_wire;
    t[24..28].copy_from_slice(&(MAX_PHYSIOLOGICAL_PULSE_BPM + 1).to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::OutOfBoundsPhysiologicalPulse { .. })
    ));

    // 13. Latency SLO exceeded [28..36]
    let mut t = valid_wire;
    t[28..36].copy_from_slice(&(MAX_BIOMETRIC_LIVENESS_LATENCY_NS + 1).to_le_bytes());
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::LatencySloExceeded { .. })
    ));

    // 14. Identical sensor/verifier HGEI [68..100]
    let mut t = valid_wire;
    t[68..100].copy_from_slice(&sensor.0);
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::IdenticalEndpoints)
    ));

    // 15. Non-zero reserved padding [196..208]
    let mut t = valid_wire;
    t[200] = 0xAA;
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::NonZeroReservedPadding)
    ));

    // 16. Keyed BLAKE3 MAC tamper [208..240]
    let mut t = valid_wire;
    t[239] ^= 0xFF;
    assert!(matches!(
        BiometricLivenessDescriptor::from_wire_bytes(&t),
        Err(BiometricLivenessError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage127_biometric_liveness_latency_slo_and_regression_enforcement() {
    let same = HgeiV3([0x99u8; 32]);
    assert!(matches!(
        BiometricLivenessEngine::new(same, same, [0u8; 32]),
        Err(BiometricLivenessError::IdenticalEndpoints)
    ));

    let sensor = HgeiV3([0xB5u8; 32]);
    let verifier = HgeiV3([0xB6u8; 32]);
    let mut engine = BiometricLivenessEngine::new(sensor, verifier, [0x66u8; 32]).unwrap();

    assert!(matches!(
        engine.execute_step1_extract_cancelable_biohash(MODALITY_IRIS_GABOR_PHASE, &[]),
        Err(BiometricLivenessError::EmptyFeatureShards)
    ));
    assert!(matches!(
        engine.execute_step2_verify_pad_liveness_challenge(&[]),
        Err(BiometricLivenessError::EmptyPadLivenessProbes)
    ));

    let biohash_root = engine
        .execute_step1_extract_cancelable_biohash(MODALITY_IRIS_GABOR_PHASE, &build_shards(4))
        .unwrap();
    let pad_digest = engine
        .execute_step2_verify_pad_liveness_challenge(&build_probes(2))
        .unwrap();

    let desc = engine
        .execute_step3_latch_biometric_attestation_state(
            5,
            MODALITY_IRIS_GABOR_PHASE,
            16,
            256,
            188,
            990,
            72,
            biohash_root,
            pad_digest,
        )
        .unwrap();
    assert!(desc.execution_latency_ns <= MAX_BIOMETRIC_LIVENESS_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_latch_biometric_attestation_state(
            4,
            MODALITY_IRIS_GABOR_PHASE,
            16,
            256,
            188,
            990,
            72,
            biohash_root,
            pad_digest,
        ),
        Err(BiometricLivenessError::InvalidEpochProgression {
            previous: 5,
            attempted: 4
        })
    ));
}
