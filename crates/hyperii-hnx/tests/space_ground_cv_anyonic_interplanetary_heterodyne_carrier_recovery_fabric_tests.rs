#![forbid(unsafe_code)]

use hyperii_crypto::blake3_hash;
use hyperii_hnx::{
    derive_merkle_root_hamv, make_test_hamv_node, HamvCarrierLinkNode, HamvCarrierRecoveryEngine,
    HamvDescriptor, HamvError, HAMV_DESCRIPTOR_BYTES, MAX_HAMV_LATENCY_NS,
    PROFILE_INTERPLANETARY_DOPPLER_PILOT_AIDED, PROFILE_OPTICAL_COHERENT_COSTAS_LOOP,
    PROFILE_STOKES_DUAL_POLARIZATION_DEMUX,
};

fn build_engine() -> HamvCarrierRecoveryEngine {
    HamvCarrierRecoveryEngine::new(
        blake3_hash(b"HAMV-INT-MAC-KEY-V1"),
        blake3_hash(b"HAMV-INT-TX-HGEI-V1"),
        blake3_hash(b"HAMV-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage302_hamv_heterodyne_carrier_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let links_e1: Vec<HamvCarrierLinkNode> = (0..3).map(|i| make_test_hamv_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_OPTICAL_COHERENT_COSTAS_LOOP, 1, &links_e1, 410_000)
        .expect("epoch 1 carrier recovery must latch");
    assert_eq!(wire1.len(), HAMV_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_frames(), 1);

    let verified1 =
        HamvDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&links_e1))
            .expect("epoch 1 wire frame must verify");
    assert_eq!(verified1, desc1);

    let prev_root = engine.last_state_root();
    let links_e2: Vec<HamvCarrierLinkNode> = (0..6).map(|i| make_test_hamv_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(
            PROFILE_INTERPLANETARY_DOPPLER_PILOT_AIDED,
            2,
            &links_e2,
            720_000,
        )
        .expect("epoch 2 carrier recovery must latch");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_frames(), 2);
    assert_eq!(
        desc2.carrier_merkle_root,
        derive_merkle_root_hamv(&links_e2)
    );
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);

    let verified2 =
        HamvDescriptor::verify_bytes(&wire2, &engine.mac_key(), &prev_root, Some(&links_e2))
            .expect("epoch 2 wire frame must verify against chained root");
    assert_eq!(verified2, desc2);
}

#[test]
fn integration_stage302_hamv_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let links_e1: Vec<HamvCarrierLinkNode> = (0..2).map(|i| make_test_hamv_node(i, 4)).collect();

    engine
        .execute_and_latch(
            PROFILE_STOKES_DUAL_POLARIZATION_DEMUX,
            4,
            &links_e1,
            200_000,
        )
        .expect("initial epoch 4 latch must succeed");
    let snapshot_root = engine.last_state_root();

    let replay_err = engine
        .execute_and_latch(
            PROFILE_STOKES_DUAL_POLARIZATION_DEMUX,
            4,
            &links_e1,
            200_000,
        )
        .expect_err("replaying epoch 4 must be rejected");
    assert_eq!(
        replay_err,
        HamvError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 4,
        }
    );

    let rollback_err = engine
        .execute_and_latch(
            PROFILE_STOKES_DUAL_POLARIZATION_DEMUX,
            3,
            &links_e1,
            200_000,
        )
        .expect_err("rolling back to epoch 3 must be rejected");
    assert_eq!(
        rollback_err,
        HamvError::NonMonotonicEpoch {
            last_epoch: 4,
            provided_epoch: 3,
        }
    );

    let slo_err = engine
        .execute_and_latch(
            PROFILE_STOKES_DUAL_POLARIZATION_DEMUX,
            5,
            &links_e1,
            MAX_HAMV_LATENCY_NS + 100,
        )
        .expect_err("SLO excess must be rejected");
    assert!(matches!(slo_err, HamvError::LatencySloExceeded { .. }));

    assert_eq!(engine.last_epoch(), 4);
    assert_eq!(engine.last_state_root(), snapshot_root);
}

#[test]
fn integration_stage302_hamv_adversarial_16_point_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let links: Vec<HamvCarrierLinkNode> = (0..5).map(|i| make_test_hamv_node(i, 1)).collect();

    let (_desc, clean_wire) = engine
        .execute_and_latch(PROFILE_OPTICAL_COHERENT_COSTAS_LOOP, 1, &links, 450_000)
        .expect("clean latch must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // magic[0]
        4,   // version
        5,   // flags
        6,   // profile_id
        8,   // epoch
        12,  // evaluated_links_count
        16,  // mean_carrier_linewidth_tolerance_khz
        24,  // mean_polarization_extinction_db_x100
        40,  // execution_latency_ns
        48,  // tx_master_hgei
        80,  // rx_target_hgei
        112, // carrier_merkle_root
        144, // telemetry_digest
        176, // latched_post_state_root
        208, // keyed_blake3_mac[0]
        239, // keyed_blake3_mac[31]
    ];

    for offset in tamper_offsets {
        let mut mutated = clean_wire;
        mutated[offset] ^= 0x01;
        let res = HamvDescriptor::verify_bytes(&mutated, &engine.mac_key(), &genesis, Some(&links));
        assert!(
            res.is_err(),
            "tampering HAMV wire byte offset {offset} must fail verification"
        );
    }
}
