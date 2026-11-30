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
    // ADR-306: BLE 5.4 PAwR rotates every 900s (t / 900) & collision-free subevent slot assignment
    let token_t0 = compute_rotating_privacy_token(&[0x44; 32], 1800, 42);
    let token_same_window = compute_rotating_privacy_token(&[0x44; 32], 2699, 42);
    let token_next_window = compute_rotating_privacy_token(&[0x44; 32], 2700, 42);
    assert_eq!(token_t0.len(), 24);
    assert_eq!(token_t0, token_same_window);
    assert_ne!(token_t0, token_next_window);
    for sub_idx in 0..32u32 {
        let slot = pawr_assign_subevent_slot(&HgeiV3([sub_idx as u8; 32]), 7, 32);
        assert!(slot < 32);
    }

    // ADR-307: Exhaustive 9-combination RFC 5780 NAT Strategy Matrix
    let behaviors = [
        NatMappingBehavior::EndpointIndependent,
        NatMappingBehavior::EndpointDependentSequential { delta: 2 },
        NatMappingBehavior::EndpointDependentRandom,
    ];
    for &a in &behaviors {
        for &b in &behaviors {
            let strat = select_nat_traversal_strategy(a, b);
            match (a, b) {
                (
                    NatMappingBehavior::EndpointIndependent,
                    NatMappingBehavior::EndpointIndependent,
                ) => {
                    assert_eq!(strat, NatTraversalStrategy::DirectOnePacketIce);
                }
                (
                    NatMappingBehavior::EndpointIndependent,
                    NatMappingBehavior::EndpointDependentSequential { delta },
                )
                | (
                    NatMappingBehavior::EndpointDependentSequential { delta },
                    NatMappingBehavior::EndpointIndependent,
                ) => {
                    assert_eq!(
                        strat,
                        NatTraversalStrategy::SequentialDeltaBurst {
                            predicted_delta: delta,
                            probe_count: 8
                        }
                    );
                }
                (
                    NatMappingBehavior::EndpointIndependent,
                    NatMappingBehavior::EndpointDependentRandom,
                )
                | (
                    NatMappingBehavior::EndpointDependentRandom,
                    NatMappingBehavior::EndpointIndependent,
                ) => {
                    assert_eq!(
                        strat,
                        NatTraversalStrategy::Bounded1DBirthdayWalk {
                            probes_per_side: 192
                        }
                    );
                }
                _ => {
                    assert_eq!(strat, NatTraversalStrategy::Forbidden2DUseRelayImmediately);
                }
            }
        }
    }
}

#[test]
fn integration_drr_and_gp_gfr_routing() {
    // ADR-308: 1 KiB Preemptive DRR Relay — 64 KiB P3Bulk followed by 128B P0Control
    let mut sched = DrrRelayScheduler::new();
    sched.enqueue_frame(TrafficClass::P3Bulk, 100, &vec![0xBB; 65_536]);
    // Pop 1st 1 KiB P3Bulk cell
    let first_cell = sched.pop_next_cell().unwrap();
    assert_eq!(first_cell.class, TrafficClass::P3Bulk);
    assert_eq!(first_cell.payload_chunk.len(), 1024);
    // Enqueue 128B P0Control mid-stream -> preempts immediately on next cell!
    sched.enqueue_frame(TrafficClass::P0Control, 1, &[0xCC; 128]);
    let preempt_cell = sched.pop_next_cell().unwrap();
    assert_eq!(preempt_cell.class, TrafficClass::P0Control);
    assert_eq!(preempt_cell.payload_chunk.len(), 128);

    // ADR-305: GP-GFR Greedy Void Escape (A=1 <-> B=2 where B's link to Dest=4 is severed; C=3 reaches Dest=4)
    let mut mode = GpGfrMode::Greedy { active_tree: 0 };
    let mut trail = EdgeBloomTrail::new();
    // Step 1: From A (node 1, dist [3,3,3]), greedy picks B (node 2, dist [2,2,2])
    let neighbors_of_a = vec![
        MeshNeighbor {
            node_id: 2,
            tree_distances_to_dest: [2, 2, 2],
        },
        MeshNeighbor {
            node_id: 3,
            tree_distances_to_dest: [4, 4, 4],
        },
    ];
    let hop1 = gp_gfr_select_next_hop(1, [3, 3, 3], &mut mode, &mut trail, &neighbors_of_a);
    assert_eq!(hop1, Some(2));

    // Step 2: At B (node 2, dist [2,2,2]), direct link to Dest is severed (Greedy Void! Only neighbor A=1 has dist [3,3,3] >= 2)
    let neighbors_of_b = vec![MeshNeighbor {
        node_id: 1,
        tree_distances_to_dest: [3, 3, 3],
    }];
    let hop2 = gp_gfr_select_next_hop(2, [2, 2, 2], &mut mode, &mut trail, &neighbors_of_b);
    assert_eq!(hop2, Some(1));
    assert!(matches!(mode, GpGfrMode::PressureRecovery { .. }));
    assert!(trail.contains_edge(2, 1));

    // Step 3: Back at A (node 1) in PressureRecovery, EdgeBloomTrail blocks ping-pong back to B (node 2) and routes to C (node 3)!
    let hop3 = gp_gfr_select_next_hop(1, [3, 3, 3], &mut mode, &mut trail, &neighbors_of_a);
    assert_eq!(hop3, Some(3));
    assert!(trail.contains_edge(1, 3));

    // Step 4: At C (node 3, dist [4,4,4]), neighbor Dest (node 4, dist [0,0,0]) is strictly closer than void_entry_dist (2) -> resumes Greedy!
    let neighbors_of_c = vec![MeshNeighbor {
        node_id: 4,
        tree_distances_to_dest: [0, 0, 0],
    }];
    let hop4 = gp_gfr_select_next_hop(3, [4, 4, 4], &mut mode, &mut trail, &neighbors_of_c);
    assert_eq!(hop4, Some(4));
    assert!(matches!(mode, GpGfrMode::Greedy { .. }));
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
