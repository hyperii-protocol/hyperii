#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hds-hnr` Proximity, NAT Matrix, DRR & GP-GFR (`ADR-305..308`)

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::{
    compute_rotating_privacy_token, gp_gfr_select_next_hop, pawr_assign_subevent_slot,
    select_nat_traversal_strategy, DrrRelayScheduler, EdgeBloomTrail, GpGfrMode, MeshNeighbor,
    NatMappingBehavior, NatTraversalStrategy,
};
use hyperii_hnx::TrafficClass;

#[test]
fn integration_ble_pawr_and_nat_strategy_matrix() {
    let token = compute_rotating_privacy_token(&[0x44; 32], 1800, 42);
    assert_eq!(token.len(), 24);
    let slot = pawr_assign_subevent_slot(&HgeiV3([0x11; 32]), 7, 32);
    assert!(slot < 32);

    assert_eq!(
        select_nat_traversal_strategy(
            NatMappingBehavior::EndpointDependentRandom,
            NatMappingBehavior::EndpointDependentRandom
        ),
        NatTraversalStrategy::Forbidden2DUseRelayImmediately
    );
}

#[test]
fn integration_drr_and_gp_gfr_routing() {
    let mut sched = DrrRelayScheduler::new();
    sched.enqueue_frame(TrafficClass::P1RealtimeRpc, 1, &[0xAA; 512]);
    let cell = sched.pop_next_cell().unwrap();
    assert_eq!(cell.payload_chunk.len(), 512);

    let mut mode = GpGfrMode::Greedy { active_tree: 0 };
    let mut trail = EdgeBloomTrail::new();
    let neighbors = vec![MeshNeighbor {
        node_id: 2,
        tree_distances_to_dest: [3, 3, 3],
    }];
    let next = gp_gfr_select_next_hop(1, [5, 5, 5], &mut mode, &mut trail, &neighbors);
    assert_eq!(next, Some(2));
}
