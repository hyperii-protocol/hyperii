#![forbid(unsafe_code)]

use hyperii_crypto::secret_shuffle::{
    SecretShuffleDescriptor, SecretShuffleEngine, SecretShuffleError, MAX_SHUFFLE_LATENCY_NS,
    SECRET_SHUFFLE_WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage96_secret_shuffle_multi_party_anonymous_coordination() {
    let auth_key = [0x8Eu8; 32];
    let coord = HgeiV3([0x33u8; 32]);
    let engine = SecretShuffleEngine::new(coord, auth_key, 3, 5).expect("Engine init ok");

    // Round 1: 5 encrypted coordination proposals
    let proposals = vec![
        [0x01u8; 32],
        [0x02u8; 32],
        [0x03u8; 32],
        [0x04u8; 32],
        [0x05u8; 32],
    ];
    let seed_r1 = [0xA1u8; 32];
    let (shuffled1, in_commit1, out_root1) = engine
        .execute_step1_reencrypt_and_permute(1, &proposals, &seed_r1)
        .expect("Round 1 Step 1 ok");
    assert_eq!(shuffled1.len(), 5);

    let zk_root1 = engine
        .execute_step2_evaluate_zk_shuffle_argument(
            1,
            in_commit1,
            out_root1,
            b"zk_proof_permutation_r1",
        )
        .expect("Round 1 Step 2 ok");

    let shares1 = vec![
        (1u16, [0x11u8; 32]),
        (2u16, [0x22u8; 32]),
        (4u16, [0x44u8; 32]),
    ];
    let uuid1 = [0xC1u8; 16];
    let desc1 = engine
        .execute_step3_threshold_decrypt_and_latch(
            1,
            uuid1,
            proposals.len() as u16,
            in_commit1,
            out_root1,
            zk_root1,
            &shares1,
        )
        .expect("Round 1 Step 3 ok");

    assert_eq!(desc1.shuffle_round_id, 1);
    assert_eq!(desc1.shuffled_element_count, 5);
    assert!(engine.verify_shuffle_descriptor(&desc1).is_ok());

    // Round 2
    let seed_r2 = [0xA2u8; 32];
    let (shuffled2, in_commit2, out_root2) = engine
        .execute_step1_reencrypt_and_permute(2, &shuffled1, &seed_r2)
        .expect("Round 2 Step 1 ok");
    assert_eq!(shuffled2.len(), 5);

    let zk_root2 = engine
        .execute_step2_evaluate_zk_shuffle_argument(
            2,
            in_commit2,
            out_root2,
            b"zk_proof_permutation_r2",
        )
        .expect("Round 2 Step 2 ok");

    let shares2 = vec![
        (2u16, [0x22u8; 32]),
        (3u16, [0x33u8; 32]),
        (5u16, [0x55u8; 32]),
    ];
    let uuid2 = [0xC2u8; 16];
    let desc2 = engine
        .execute_step3_threshold_decrypt_and_latch(
            2, uuid2, 5, in_commit2, out_root2, zk_root2, &shares2,
        )
        .expect("Round 2 Step 3 ok");

    assert_eq!(desc2.shuffle_round_id, 2);
    assert_eq!(engine.current_round(), 2);
    assert!(engine.verify_shuffle_descriptor(&desc2).is_ok());
}

#[test]
fn integration_stage96_secret_shuffle_tampered_mac_and_bit_flip() {
    let auth_key = [0x9Fu8; 32];
    let coord = HgeiV3([0x44u8; 32]);
    let engine = SecretShuffleEngine::new(coord, auth_key, 2, 3).expect("Init ok");

    let ciphers = vec![[0x0Au8; 32], [0x0Bu8; 32]];
    let (shuffled, in_commit, out_root) = engine
        .execute_step1_reencrypt_and_permute(1, &ciphers, &[0x55u8; 32])
        .expect("Step 1");
    let zk_root = engine
        .execute_step2_evaluate_zk_shuffle_argument(1, in_commit, out_root, b"wit")
        .expect("Step 2");
    let shares = vec![(1u16, [0x11u8; 32]), (2u16, [0x22u8; 32])];
    let desc = engine
        .execute_step3_threshold_decrypt_and_latch(
            1,
            [0xAAu8; 16],
            shuffled.len() as u16,
            in_commit,
            out_root,
            zk_root,
            &shares,
        )
        .expect("Step 3");

    let mut raw = desc.to_bytes();
    assert_eq!(raw.len(), SECRET_SHUFFLE_WIRE_LEN);

    // Bit flip at offset 12 (round id)
    raw[12] ^= 0x01;
    let tampered = SecretShuffleDescriptor::from_bytes(&raw).expect("Parses wire format");
    assert_eq!(
        tampered.verify_mac(&auth_key),
        Err(SecretShuffleError::MacVerificationFailed)
    );

    // Corrupted MAC bytes directly
    let mut bad_mac_raw = desc.to_bytes();
    bad_mac_raw[215] ^= 0xFF;
    let bad_mac_desc = SecretShuffleDescriptor::from_bytes(&bad_mac_raw).expect("Valid struct");
    assert_eq!(
        bad_mac_desc.verify_mac(&auth_key),
        Err(SecretShuffleError::MacVerificationFailed)
    );

    // Corrupted magic
    bad_mac_raw[0] = 0x00;
    assert_eq!(
        SecretShuffleDescriptor::from_bytes(&bad_mac_raw),
        Err(SecretShuffleError::InvalidMagic)
    );
}

#[test]
fn integration_stage96_secret_shuffle_latency_slo_and_regression_enforcement() {
    let auth_key = [0x55u8; 32];
    let coord = HgeiV3([0x77u8; 32]);
    let engine = SecretShuffleEngine::new(coord, auth_key, 2, 3).expect("Init ok");

    let ciphers = vec![[0x01u8; 32], [0x02u8; 32]];
    let (_, in_commit, out_root) = engine
        .execute_step1_reencrypt_and_permute(5, &ciphers, &[0x42u8; 32])
        .expect("Step 1");
    let zk_root = engine
        .execute_step2_evaluate_zk_shuffle_argument(5, in_commit, out_root, b"proof")
        .expect("Step 2");

    // Duplicate share index rejected
    let dup_shares = vec![(1u16, [0x11u8; 32]), (1u16, [0x22u8; 32])];
    let dup_res = engine.execute_step3_threshold_decrypt_and_latch(
        5,
        [0x99u8; 16],
        2,
        in_commit,
        out_root,
        zk_root,
        &dup_shares,
    );
    assert_eq!(dup_res, Err(SecretShuffleError::DuplicateShareIndex(1)));

    // Commit valid round 5
    let ok_shares = vec![(1u16, [0x11u8; 32]), (2u16, [0x22u8; 32])];
    let desc = engine
        .execute_step3_threshold_decrypt_and_latch(
            5,
            [0x99u8; 16],
            2,
            in_commit,
            out_root,
            zk_root,
            &ok_shares,
        )
        .expect("Step 3 ok");

    assert_eq!(engine.current_round(), 5);
    assert!(desc.execution_latency_ns <= MAX_SHUFFLE_LATENCY_NS);

    // Monotonic round regression rejection (round 5 again, and round 4)
    let reg1 = engine.execute_step1_reencrypt_and_permute(5, &ciphers, &[0x42u8; 32]);
    assert_eq!(
        reg1,
        Err(SecretShuffleError::InvalidRoundProgression {
            previous: 5,
            attempted: 5,
        })
    );

    let reg2 = engine.execute_step1_reencrypt_and_permute(4, &ciphers, &[0x42u8; 32]);
    assert_eq!(
        reg2,
        Err(SecretShuffleError::InvalidRoundProgression {
            previous: 5,
            attempted: 4,
        })
    );

    // Round 6 (forward progression) succeeds
    let fwd = engine.execute_step1_reencrypt_and_permute(6, &ciphers, &[0x43u8; 32]);
    assert!(fwd.is_ok());
}
