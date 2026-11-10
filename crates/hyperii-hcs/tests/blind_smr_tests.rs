#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::blind_smr::{
    BlindSmrDescriptor, BlindSmrEngine, BlindSmrError, BlindedCommandProposalEntry,
    ThresholdValidatorShareEntry, BLIND_SMR_MAGIC, BLIND_SMR_WIRE_LEN, FLAG_ALL_BLIND_SMR_STAGES,
    PROFILE_ASYNCHRONOUS_DAG_RIDER, PROFILE_CENTENNIAL_FINALITY_SMR, PROFILE_FROST_BLIND_PBFT,
    PROFILE_POST_QUANTUM_HOTSTUFF,
};
use std::time::{Duration, Instant};

fn make_hgei(tag: u8) -> HgeiV3 {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[15] = tag;
    b[31] = tag;
    HgeiV3(b)
}

fn sample_proposals(count: usize) -> Vec<BlindedCommandProposalEntry> {
    (0..count)
        .map(|i| BlindedCommandProposalEntry {
            proposal_index: i as u32,
            client_nonce: 1000 + (i as u64),
            blinded_ciphertext_commitment: [((i * 11) & 0xFF) as u8; 32],
            zk_blinding_proof_digest: [((i * 19) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_validator_shares(count: usize) -> Vec<ThresholdValidatorShareEntry> {
    (0..count)
        .map(|i| ThresholdValidatorShareEntry {
            validator_index: i as u32,
            validator_hgei: [(((i + 1) * 29) & 0xFF) as u8; 32],
            partial_signature_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
            lagrange_share_commitment: [(((i + 1) * 43) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage131_blind_smr_lifecycle() {
    let coordinator = make_hgei(0x11);
    let sequencer = make_hgei(0x22);
    let mut engine = BlindSmrEngine::new(0);

    let proposals = sample_proposals(4);
    let validator_shares = sample_validator_shares(3); // 3 shares out of 4 validators

    // Epoch 1: FROST-Blind-PBFT
    let (desc1, wire1) = engine
        .execute_full_blind_smr_lifecycle(
            1,
            PROFILE_FROST_BLIND_PBFT,
            4,
            &proposals,
            &validator_shares,
            2048,
            &coordinator,
            &sequencer,
            &[0x01; 32],
        )
        .expect("epoch 1 blind SMR should succeed");

    assert_eq!(desc1.magic, BLIND_SMR_MAGIC);
    assert_eq!(desc1.smr_epoch, 1);
    assert_eq!(desc1.consensus_profile, PROFILE_FROST_BLIND_PBFT);
    assert_eq!(desc1.stage_flags, FLAG_ALL_BLIND_SMR_STAGES);
    assert_eq!(desc1.batch_proposal_count, 4);
    assert_eq!(desc1.threshold_shares, 3);
    assert_eq!(desc1.total_validators, 4);
    let decoded1 = BlindSmrDescriptor::from_wire_bytes(&wire1).expect("decode wire1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: Post-Quantum HotStuff
    let proposals2 = sample_proposals(8);
    let validator_shares2 = sample_validator_shares(5); // 5 shares out of 7 validators (f=2, 2f+1=5)
    let (desc2, wire2) = engine
        .execute_full_blind_smr_lifecycle(
            2,
            PROFILE_POST_QUANTUM_HOTSTUFF,
            7,
            &proposals2,
            &validator_shares2,
            4096,
            &coordinator,
            &sequencer,
            &desc1.post_smr_state_root,
        )
        .expect("epoch 2 blind SMR should succeed");

    assert_eq!(desc2.smr_epoch, 2);
    assert_eq!(desc2.consensus_profile, PROFILE_POST_QUANTUM_HOTSTUFF);
    assert_eq!(desc2.total_validators, 7);
    assert_eq!(desc2.threshold_shares, 5);
    assert_ne!(desc1.post_smr_state_root, desc2.post_smr_state_root);
    let decoded2 = BlindSmrDescriptor::from_wire_bytes(&wire2).expect("decode wire2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: Asynchronous DAG-Rider
    let proposals3 = sample_proposals(12);
    let validator_shares3 = sample_validator_shares(3); // 3 shares out of 4 validators
    let (desc3, wire3) = engine
        .execute_full_blind_smr_lifecycle(
            3,
            PROFILE_ASYNCHRONOUS_DAG_RIDER,
            4,
            &proposals3,
            &validator_shares3,
            8192,
            &coordinator,
            &sequencer,
            &desc2.post_smr_state_root,
        )
        .expect("epoch 3 blind SMR should succeed");

    assert_eq!(desc3.smr_epoch, 3);
    assert_eq!(desc3.consensus_profile, PROFILE_ASYNCHRONOUS_DAG_RIDER);
    let decoded3 = BlindSmrDescriptor::from_wire_bytes(&wire3).expect("decode wire3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Centennial Finality SMR
    let proposals4 = sample_proposals(16);
    let validator_shares4 = sample_validator_shares(7); // 7 shares out of 10 validators (f=3, 2f+1=7)
    let (desc4, wire4) = engine
        .execute_full_blind_smr_lifecycle(
            4,
            PROFILE_CENTENNIAL_FINALITY_SMR,
            10,
            &proposals4,
            &validator_shares4,
            16384,
            &coordinator,
            &sequencer,
            &desc3.post_smr_state_root,
        )
        .expect("epoch 4 blind SMR should succeed");

    assert_eq!(desc4.smr_epoch, 4);
    assert_eq!(desc4.consensus_profile, PROFILE_CENTENNIAL_FINALITY_SMR);
    assert_ne!(desc3.post_smr_state_root, desc4.post_smr_state_root);
    let decoded4 = BlindSmrDescriptor::from_wire_bytes(&wire4).expect("decode wire4");
    assert_eq!(decoded4, desc4);
}

#[test]
#[allow(clippy::type_complexity)]
fn integration_stage131_blind_smr_16_point_tamper_matrix() {
    let coordinator = make_hgei(0x33);
    let sequencer = make_hgei(0x44);
    let mut engine = BlindSmrEngine::new(0);

    let proposals = sample_proposals(2);
    let validator_shares = sample_validator_shares(3); // 3 shares out of 4 validators

    let (base_desc, canonical_wire) = engine
        .execute_full_blind_smr_lifecycle(
            1,
            PROFILE_FROST_BLIND_PBFT,
            4,
            &proposals,
            &validator_shares,
            2048,
            &coordinator,
            &sequencer,
            &[0x55; 32],
        )
        .expect("base descriptor");

    assert_eq!(canonical_wire.len(), BLIND_SMR_WIRE_LEN);
    assert_eq!(base_desc.smr_epoch, 1);

    // 16 distinct tamper vectors
    let tamper_cases: Vec<(&str, Box<dyn Fn(&mut [u8; BLIND_SMR_WIRE_LEN])>)> = vec![
        ("01_magic_corrupted", Box::new(|w| w[0] ^= 0xFF)),
        ("02_version_unsupported", Box::new(|w| w[4] = 99)),
        ("03_stage_flags_invalid", Box::new(|w| w[5] = 0x01)),
        (
            "04_consensus_profile_unsupported",
            Box::new(|w| {
                w[6] = 0x99;
                w[7] = 0x00;
            }),
        ),
        (
            "05_smr_epoch_zero",
            Box::new(|w| {
                w[8] = 0;
                w[9] = 0;
                w[10] = 0;
                w[11] = 0;
            }),
        ),
        (
            "06_total_validators_insufficient",
            Box::new(|w| {
                w[12] = 0;
                w[13] = 0;
                w[14] = 0;
                w[15] = 2; // min is 4
            }),
        ),
        (
            "07_threshold_shares_insufficient",
            Box::new(|w| {
                w[16] = 0;
                w[17] = 0;
                w[18] = 0;
                w[19] = 2; // min is 3
            }),
        ),
        (
            "08_batch_proposal_count_zero",
            Box::new(|w| {
                w[20] = 0;
                w[21] = 0;
                w[22] = 0;
                w[23] = 0;
            }),
        ),
        (
            "09_zk_circuit_constraints_insufficient",
            Box::new(|w| {
                w[24] = 0;
                w[25] = 0;
                w[26] = 0x01;
                w[27] = 0x00; // 256 < min 1024
            }),
        ),
        (
            "10_execution_latency_slo_exceeded",
            Box::new(|w| {
                let high_lat: u64 = 20_000_000;
                w[28..36].copy_from_slice(&high_lat.to_be_bytes());
            }),
        ),
        ("11_coordinator_node_mutated", Box::new(|w| w[40] ^= 0x01)),
        (
            "12_state_sequencer_node_mutated",
            Box::new(|w| w[72] ^= 0x02),
        ),
        (
            "13_blinded_batch_root_mutated",
            Box::new(|w| w[105] ^= 0x04),
        ),
        (
            "14_quorum_proof_digest_mutated",
            Box::new(|w| w[140] ^= 0x08),
        ),
        ("15_reserved_padding_non_zero", Box::new(|w| w[198] = 0x01)),
        ("16_mac_signature_corrupted", Box::new(|w| w[239] ^= 0xAA)),
    ];

    assert_eq!(tamper_cases.len(), 16);

    for (name, mutator) in tamper_cases {
        let mut corrupted = canonical_wire;
        mutator(&mut corrupted);
        let result = BlindSmrDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper vector '{name}' must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage131_blind_smr_latency_slo_and_regression_enforcement() {
    let coordinator = make_hgei(0x55);
    let sequencer = make_hgei(0x66);
    let mut engine = BlindSmrEngine::new(10);

    let proposals = sample_proposals(2);
    let validator_shares = sample_validator_shares(3);

    // Monotonic epoch regression rejection
    let err_regress = engine.execute_full_blind_smr_lifecycle(
        10, // equal to current
        PROFILE_FROST_BLIND_PBFT,
        4,
        &proposals,
        &validator_shares,
        2048,
        &coordinator,
        &sequencer,
        &[0x11; 32],
    );
    assert!(matches!(
        err_regress,
        Err(BlindSmrError::InvalidEpochProgression {
            previous: 10,
            attempted: 10
        })
    ));

    // Identical endpoint rejection
    let err_endpoints = engine.execute_full_blind_smr_lifecycle(
        11,
        PROFILE_FROST_BLIND_PBFT,
        4,
        &proposals,
        &validator_shares,
        2048,
        &coordinator,
        &coordinator, // identical!
        &[0x11; 32],
    );
    assert_eq!(err_endpoints.err(), Some(BlindSmrError::IdenticalEndpoints));

    // Latency SLO exceeded simulation
    let root = engine
        .execute_step1_ingest_blinded_batch(PROFILE_FROST_BLIND_PBFT, &proposals)
        .expect("step 1");
    let quorum_proof = engine
        .execute_step2_aggregate_threshold_votes(
            &root,
            PROFILE_FROST_BLIND_PBFT,
            4,
            &validator_shares,
            2048,
        )
        .expect("step 2");

    let simulated_past_instant = Instant::now()
        .checked_sub(Duration::from_millis(15))
        .unwrap_or_else(Instant::now);

    let err_latency = engine.execute_step3_latch_blind_smr_state(
        11,
        PROFILE_FROST_BLIND_PBFT,
        4,
        3,
        2,
        2048,
        &coordinator,
        &sequencer,
        &[0x11; 32],
        &root,
        &quorum_proof,
        simulated_past_instant,
    );
    assert!(matches!(
        err_latency,
        Err(BlindSmrError::LatencySloExceeded { .. })
    ));
}
