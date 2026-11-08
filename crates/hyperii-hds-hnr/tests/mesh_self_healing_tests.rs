#![forbid(unsafe_code)]
//! # Stage 83 Integration Tests: Autonomous Self-Healing Mesh & Dynamic Quorum Re-Balancing
//!
//! Master Specification Chapter 5, 8, 10, 14; Table 11.4;
//! `CONF-065`, `ADR-008`, `ADR-010`, `ADR-305`, `ADR-310`, `ADR-324`, `ADR-327`, `ADR-335`.

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::mesh_self_healing::{
    MeshSelfHealingDescriptor, MeshSelfHealingEngine, FLAG_BYZANTINE_SLASHED,
    FLAG_QUORUM_RESHARDED, FLAG_REPUTATION_MONITORED, FLAG_VOID_HEALED, SELF_HEALING_MAGIC,
    WIRE_LEN,
};

#[test]
fn integration_stage83_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x73u8; 32];
    let coordinator = HgeiV3([0x93u8; 32]);
    let engine = MeshSelfHealingEngine::new(auth_key, coordinator);

    let reputations = [990, 950, 930, 970, 450, 960, 920, 940, 300, 980]; // 2 slashed
    let salt = [0x55u8; 32];
    let desc = engine
        .run_full_mesh_self_healing(&reputations, 700, 16, 4_200_000, 10, salt)
        .expect("self-healing execution succeeds");

    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &SELF_HEALING_MAGIC);
    assert_eq!(wire[4], 1);
    assert_eq!(
        wire[5],
        FLAG_REPUTATION_MONITORED
            | FLAG_BYZANTINE_SLASHED
            | FLAG_VOID_HEALED
            | FLAG_QUORUM_RESHARDED
    );
    assert_eq!(desc.slashed_node_count, 2);
    assert_eq!(desc.active_quorum_size, 8);
    assert_eq!(desc.healed_routes_count, 16);
    assert_eq!(desc.healing_latency_ns, 4_200_000);

    let decoded = MeshSelfHealingDescriptor::decode(&wire).expect("decoding succeeds");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // Wrong auth key must fail verification
    let wrong_key = [0x74u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // 16-point tamper rejection matrix
    let tamper_indices = [0, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32, 64, 96, 128, 160, 191];
    for &idx in &tamper_indices {
        let mut tampered = wire;
        tampered[idx] ^= 0x77;
        if idx <= 4 {
            assert!(MeshSelfHealingDescriptor::decode(&tampered).is_err());
        } else {
            let t_desc = MeshSelfHealingDescriptor::decode(&tampered).expect("wire matches");
            assert!(!t_desc.verify_mac(&auth_key));
        }
    }
}

#[test]
fn integration_stage83_byzantine_reputation_slashing_and_isolation() {
    let auth_key = [0x75u8; 32];
    let coordinator = HgeiV3([0x95u8; 32]);
    let engine = MeshSelfHealingEngine::new(auth_key, coordinator);

    // 8 nodes with 3 rogue/Byzantine nodes (< 700 bps)
    let reputations = [980, 400, 920, 350, 990, 910, 200, 940];
    let (slashing_root, slashed, avg) = engine
        .execute_step1_reputation_and_slashing(&reputations, 700)
        .expect("slashing evaluation succeeds");

    assert_ne!(slashing_root, [0u8; 32]);
    assert_eq!(slashed, 3);
    let expected_avg = (980 + 400 + 920 + 350 + 990 + 910 + 200 + 940) / 8;
    assert_eq!(avg, expected_avg);

    // Clean cluster with 0 slashed nodes
    let clean_reputations = [950, 980, 990, 920, 960];
    let (clean_root, clean_slashed, clean_avg) = engine
        .execute_step1_reputation_and_slashing(&clean_reputations, 700)
        .expect("clean cluster succeeds");

    assert_ne!(clean_root, [0u8; 32]);
    assert_eq!(clean_slashed, 0);
    assert!(clean_avg >= 920);
}

#[test]
fn integration_stage83_topological_void_healing_and_dynamic_quorum() {
    let auth_key = [0x76u8; 32];
    let coordinator = HgeiV3([0x96u8; 32]);
    let engine = MeshSelfHealingEngine::new(auth_key, coordinator);

    // Step 2: Void healing latency SLO bounds (sub-10ms)
    let (reanchoring, healed_count) = engine
        .execute_step2_topological_void_healing(12, 5_800_000)
        .expect("sub-10ms void healing succeeds");
    assert_ne!(reanchoring, [0u8; 32]);
    assert_eq!(healed_count, 12);

    // Latency SLO violation (10.5 ms > 10.0 ms)
    assert!(engine
        .execute_step2_topological_void_healing(12, 10_500_000)
        .is_err());

    // Step 3: Quorum re-balancing (initial 12 nodes, 3 slashed)
    let (quorum_root, active_size, threshold) = engine
        .execute_step3_dynamic_quorum_resharding(12, 3)
        .expect("dynamic resharding succeeds");
    assert_ne!(quorum_root, [0u8; 32]);
    assert_eq!(active_size, 9);
    // BFT threshold for n = 9: max_f = (9-1)/3 = 2, threshold = 9 - 2 = 7
    assert_eq!(threshold, 7);

    // Excessive slashing leaving < 4 nodes must fail
    assert!(engine
        .execute_step3_dynamic_quorum_resharding(6, 4)
        .is_err());
}
