#![forbid(unsafe_code)]
//! Integration tests for Stage 118: Centennial Protocol Sealing & Sovereign Finality Kernel

use hyperii_crypto::HgeiV3;
use hyperii_hcs::centennial_finality::{
    CentennialFinalityDescriptor, CentennialFinalityEngine, CentennialFinalityError,
    CentennialPhaseRootEntry, ValidatorWitnessShare, CENTENNIAL_FINALITY_MAGIC,
    CENTENNIAL_FINALITY_WIRE_LEN, MAX_CENTENNIAL_FINALITY_LATENCY_NS,
};

fn sample_phase_roots() -> Vec<CentennialPhaseRootEntry> {
    (1u16..=50)
        .map(|i| {
            let mut root = [0u8; 32];
            root[0..2].copy_from_slice(&i.to_be_bytes());
            root[2] = 0xAA;
            root[31] = 0xBB;
            CentennialPhaseRootEntry {
                phase_number: i,
                phase_state_root: root,
            }
        })
        .collect()
}

fn sample_validators(count: usize) -> Vec<ValidatorWitnessShare> {
    (0..count)
        .map(|i| {
            let mut hgei = [0u8; 32];
            hgei[0] = 0xDE;
            hgei[1] = 0xAD;
            hgei[2] = i as u8;
            ValidatorWitnessShare {
                validator_hgei: HgeiV3(hgei),
                signature_share: [(i as u8).wrapping_add(0x33); 64],
            }
        })
        .collect()
}

#[test]
fn integration_stage118_centennial_finality_lifecycle() {
    let authority = HgeiV3([0x10; 32]);
    let coordinator = HgeiV3([0x20; 32]);
    let initial_state = [0x55; 32];

    let mut engine = CentennialFinalityEngine::new(authority, coordinator, initial_state).unwrap();

    // Step 1: Accumulate all 50 phase roots
    let phases = sample_phase_roots();
    let golden_root = engine
        .execute_step1_accumulate_phase_roots(&phases)
        .expect("Step 1 accumulation must succeed");

    // Step 2: Quorum witness verification
    let validators = sample_validators(5);
    let quorum_digest = engine
        .execute_step2_verify_quorum_certificate(&golden_root, &validators)
        .expect("Step 2 quorum verification must succeed");

    // Step 3: Seal centennial epoch 1
    let desc1 = engine
        .execute_step3_seal_centennial_state(1, golden_root, quorum_digest, 1_000_000, 5)
        .expect("Step 3 epoch 1 seal must succeed");

    assert_eq!(desc1.magic, CENTENNIAL_FINALITY_MAGIC);
    assert_eq!(desc1.total_phases_sealed, 50);
    assert_eq!(desc1.conformance_gates_attested, 100);
    assert_eq!(desc1.centennial_epoch, 1);
    assert!(desc1.execution_latency_ns <= MAX_CENTENNIAL_FINALITY_LATENCY_NS);
    assert!(desc1.verify_mac().is_ok());

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), CENTENNIAL_FINALITY_WIRE_LEN);
    let decoded1 = CentennialFinalityDescriptor::from_wire_bytes(&wire1)
        .expect("Canonical wire decode must succeed");
    assert_eq!(desc1, decoded1);

    // Continuous progression: epoch 2
    let desc2 = engine
        .execute_step3_seal_centennial_state(2, golden_root, quorum_digest, 1_000_100, 5)
        .expect("Epoch 2 seal must succeed");
    assert_eq!(desc2.centennial_epoch, 2);
    assert_ne!(
        desc1.final_genesis_state_root,
        desc2.final_genesis_state_root
    );
    assert!(desc2.verify_mac().is_ok());
}

#[test]
fn integration_stage118_centennial_finality_16_point_tamper_matrix() {
    let authority = HgeiV3([0x31; 32]);
    let coordinator = HgeiV3([0x32; 32]);
    let mut engine = CentennialFinalityEngine::new(authority, coordinator, [0x01; 32]).unwrap();

    let phases = sample_phase_roots();
    let golden_root = engine
        .execute_step1_accumulate_phase_roots(&phases)
        .unwrap();
    let validators = sample_validators(6);
    let quorum_digest = engine
        .execute_step2_verify_quorum_certificate(&golden_root, &validators)
        .unwrap();

    let desc = engine
        .execute_step3_seal_centennial_state(1, golden_root, quorum_digest, 50_000, 6)
        .unwrap();
    let valid_wire = desc.to_wire_bytes();

    // 16-point tamper offsets covering every structural field:
    let tamper_offsets = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        6,   // total_phases_sealed
        8,   // centennial_epoch
        12,  // validator count
        16,  // conformance gates attested
        20,  // accumulated block height
        28,  // execution latency
        36,  // genesis authority HGEI
        68,  // consensus coordinator HGEI
        100, // golden Merkle tree root
        132, // quorum witness digest
        164, // final genesis state root
        196, // reserved byte
        208, // MAC byte 0
        239, // MAC byte 31
    ];

    for &offset in &tamper_offsets {
        let mut tampered = valid_wire;
        tampered[offset] ^= 0xFF;
        let res = CentennialFinalityDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte offset {offset} must fail validation"
        );
    }
}

#[test]
fn integration_stage118_centennial_finality_latency_slo_and_regression_enforcement() {
    let authority = HgeiV3([0x41; 32]);
    let coordinator = HgeiV3([0x42; 32]);
    let mut engine = CentennialFinalityEngine::new(authority, coordinator, [0xAA; 32]).unwrap();

    let phases = sample_phase_roots();
    let golden_root = engine
        .execute_step1_accumulate_phase_roots(&phases)
        .unwrap();
    let validators = sample_validators(4);
    let quorum_digest = engine
        .execute_step2_verify_quorum_certificate(&golden_root, &validators)
        .unwrap();

    // Valid epoch 10
    let desc = engine
        .execute_step3_seal_centennial_state(10, golden_root, quorum_digest, 500, 4)
        .unwrap();
    assert!(desc.execution_latency_ns <= MAX_CENTENNIAL_FINALITY_LATENCY_NS);

    // Reject epoch regression (equal epoch 10)
    let err_equal =
        engine.execute_step3_seal_centennial_state(10, golden_root, quorum_digest, 501, 4);
    assert!(matches!(
        err_equal,
        Err(CentennialFinalityError::InvalidEpochProgression { .. })
    ));

    // Reject epoch regression (earlier epoch 9)
    let err_earlier =
        engine.execute_step3_seal_centennial_state(9, golden_root, quorum_digest, 502, 4);
    assert!(matches!(
        err_earlier,
        Err(CentennialFinalityError::InvalidEpochProgression { .. })
    ));

    // Reject insufficient validators (< 4)
    let err_val =
        engine.execute_step3_seal_centennial_state(11, golden_root, quorum_digest, 503, 3);
    assert!(matches!(
        err_val,
        Err(CentennialFinalityError::InsufficientValidators { .. })
    ));
}
