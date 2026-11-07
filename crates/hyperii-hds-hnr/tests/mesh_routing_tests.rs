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

#[test]
fn integration_stage30_onion_routing_and_p2p_mesh() {
    use hyperii_hds_hnr::{
        peel_onion_layer, wrap_onion_packet, HdsP2PMessage, HdsPeerContact, OnionHopTarget,
        PeeledHop,
    };

    // 1. Verify P2P DHT Kademlia message serialization
    let sender = HgeiV3([0xAA; 32]);
    let msg = HdsP2PMessage::Neighbors {
        sender,
        nodes: vec![HdsPeerContact {
            hgei: HgeiV3([0xBB; 32]),
            ip: [192, 168, 1, 100],
            port: 9000,
            last_seen_epoch_s: 123456,
        }],
    };
    let encoded = msg.encode();
    let decoded = HdsP2PMessage::decode(&encoded).expect("Decode valid P2P message");
    assert_eq!(msg, decoded);

    // 2. Verify 2-hop Onion Routing
    let relay_secret = [0x42; 32];
    let dest_secret = [0x99; 32];
    let route = vec![
        OnionHopTarget {
            target_hgei: HgeiV3([0x12; 32]),
            shared_secret: relay_secret,
            ip: [10, 0, 0, 1],
            port: 8080,
        },
        OnionHopTarget {
            target_hgei: HgeiV3([0x34; 32]),
            shared_secret: dest_secret,
            ip: [10, 0, 0, 2],
            port: 8081,
        },
    ];

    let packet = wrap_onion_packet(&[0x55; 32], &route, b"CONFIDENTIAL_AI_DATA");
    let hop1 = peel_onion_layer(&relay_secret, 0, &packet).expect("Relay hop");
    match hop1 {
        PeeledHop::Forward { next_packet, .. } => {
            let hop2 = peel_onion_layer(&dest_secret, 1, &next_packet).expect("Dest hop");
            match hop2 {
                PeeledHop::Terminal { payload } => {
                    assert_eq!(&payload, b"CONFIDENTIAL_AI_DATA");
                }
                _ => panic!("Expected terminal hop"),
            }
        }
        _ => panic!("Expected forward hop"),
    }
}
