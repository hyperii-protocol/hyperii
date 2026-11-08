#![forbid(unsafe_code)]
//! # Stage 93 Integration Tests: Decentralized Verifiable Randomness Beacons (dVRF) & TTC
//!
//! Master Specification Chapter 4, 10, 16, 77; Table 11.4;
//! `CONF-075`, `ADR-004`, `ADR-302`, `ADR-327`, `ADR-330`, `ADR-355`.

use hyperii_crypto::randomness_beacon::{
    RandomnessBeaconDescriptor, RandomnessBeaconEngine, RandomnessBeaconError, FLAG_ALL_COMPLETED,
    MAX_BEACON_LATENCY_NS, RANDOMNESS_BEACON_MAGIC, RANDOMNESS_BEACON_WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage93_randomness_beacon_wire_codec_and_tamper_matrix() {
    let mac_key = [0x55u8; 32];
    let coordinator = HgeiV3([0x31u8; 32]);
    let prev_digest = [0x41u8; 32];
    let shares = vec![
        [0x11u8; 32],
        [0x22u8; 32],
        [0x33u8; 32],
        [0x44u8; 32],
        [0x55u8; 32],
    ];

    let engine = RandomnessBeaconEngine::new();
    let desc = engine
        .run_full_randomness_beacon(
            500,
            501,
            coordinator,
            prev_digest,
            4, // 4 of 5 BFT threshold (4 >= 2*5/3 + 1 = 4)
            5,
            12,
            &shares,
            1_450_000, // 1.45 ms < 5.0 ms SLO
            &mac_key,
        )
        .expect("Full randomness beacon walkthrough should succeed");

    let wire = desc.encode();
    assert_eq!(wire.len(), RANDOMNESS_BEACON_WIRE_LEN);
    assert_eq!(&wire[0..4], &RANDOMNESS_BEACON_MAGIC);
    assert_eq!(desc.magic, RANDOMNESS_BEACON_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(desc.stage_flags, FLAG_ALL_COMPLETED);
    assert_eq!(desc.threshold_quorum_size, 4);
    assert_eq!(desc.total_participant_nodes, 5);
    assert_eq!(desc.delay_parameter_slots, 12);
    assert_eq!(desc.beacon_epoch_round, 501);

    let decoded =
        RandomnessBeaconDescriptor::decode(&wire).expect("Descriptor decoding should succeed");
    assert_eq!(desc, decoded);
    assert!(decoded.verify_mac(&mac_key).is_ok());

    // 16-point tamper rejection matrix
    let tamper_offsets = [0, 1, 4, 5, 6, 8, 10, 12, 16, 24, 32, 64, 96, 128, 160, 200];
    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x77;
        if let Ok(t_desc) = RandomnessBeaconDescriptor::decode(&tampered) {
            assert!(
                t_desc.verify_mac(&mac_key).is_err(),
                "Tampered descriptor at byte offset {offset} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage93_dvrf_threshold_entropy_and_unbiasability() {
    let mac_key = [0x56u8; 32];
    let coordinator = HgeiV3([0x32u8; 32]);
    let genesis_beacon = [0x01u8; 32];
    let shares1 = vec![[0x10u8; 32], [0x20u8; 32], [0x30u8; 32]];
    let shares2 = vec![[0x10u8; 32], [0x20u8; 32], [0x31u8; 32]]; // single bit flip in share 3

    let engine = RandomnessBeaconEngine::new();

    // Pulse 1
    let pulse1 = engine
        .run_full_randomness_beacon(
            0,
            1,
            coordinator,
            genesis_beacon,
            3,
            3,
            5,
            &shares1,
            1_100_000,
            &mac_key,
        )
        .expect("Pulse 1 generation");

    // Pulse 2 chained to pulse 1
    let pulse2 = engine
        .run_full_randomness_beacon(
            1,
            2,
            coordinator,
            pulse1.verified_randomness_output,
            3,
            3,
            5,
            &shares1,
            1_200_000,
            &mac_key,
        )
        .expect("Pulse 2 generation");

    // Pulse 1 with perturbed share
    let pulse1_perturbed = engine
        .run_full_randomness_beacon(
            0,
            1,
            coordinator,
            genesis_beacon,
            3,
            3,
            5,
            &shares2,
            1_100_000,
            &mac_key,
        )
        .expect("Pulse 1 perturbed generation");

    // Unbiasability check: round 1 output differs completely from round 2 output
    assert_ne!(
        pulse1.verified_randomness_output,
        pulse2.verified_randomness_output
    );

    // Avalanche effect check: 1 bit flip in shares completely changes entropy pulse
    assert_ne!(
        pulse1.verified_randomness_output,
        pulse1_perturbed.verified_randomness_output
    );
    assert_ne!(
        pulse1.aggregated_threshold_signature_root,
        pulse1_perturbed.aggregated_threshold_signature_root
    );
}

#[test]
fn integration_stage93_timed_commitment_and_slo_enforcement() {
    let mac_key = [0x57u8; 32];
    let coordinator = HgeiV3([0x33u8; 32]);
    let prev_beacon = [0x99u8; 32];
    let shares = vec![[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];

    let engine = RandomnessBeaconEngine::new();

    // 1. Timed commitment delay witness verification
    let valid_desc = engine
        .run_full_randomness_beacon(
            10,
            11,
            coordinator,
            prev_beacon,
            3,
            4,
            25, // 25 slots
            &shares,
            2_100_000, // 2.10 ms < 5.0 ms SLO
            &mac_key,
        )
        .expect("Valid beacon run");
    assert_ne!(valid_desc.timed_commitment_root, [0u8; 32]);

    // 2. Strict latency SLO bound violation rejected (> 5.0 ms)
    let slo_violation = engine.run_full_randomness_beacon(
        11,
        12,
        coordinator,
        valid_desc.verified_randomness_output,
        3,
        4,
        25,
        &shares,
        MAX_BEACON_LATENCY_NS + 1, // 5.000001 ms
        &mac_key,
    );
    assert_eq!(
        slo_violation,
        Err(RandomnessBeaconError::BeaconLatencySloViolated {
            latency_ns: MAX_BEACON_LATENCY_NS + 1,
            max_ns: MAX_BEACON_LATENCY_NS
        })
    );

    // 3. Non-monotonic round rejection
    let replay_violation = engine.run_full_randomness_beacon(
        11,
        11, // equal round
        coordinator,
        prev_beacon,
        3,
        4,
        25,
        &shares,
        1_500_000,
        &mac_key,
    );
    assert_eq!(
        replay_violation,
        Err(RandomnessBeaconError::InvalidEpochProgression {
            previous: 11,
            attempted: 11
        })
    );
}
