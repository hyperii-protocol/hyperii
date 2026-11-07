//! HyperII v3.0 Stage 51 Integration Tests: Local-First Convergent State Replication & Delta-CRDTs (`ADR-337`)

#![forbid(unsafe_code)]

use hyperii_hcs::sync_crdt::{
    CrdtType, LocalFirstSyncEngine, MerkleDagNode, MerkleDagSync, SyncSessionDescriptor,
};

#[test]
fn integration_stage51_multi_node_offline_counter_convergence() {
    let partition_id = [0x51u8; 32];
    let auth_key = [0xAAu8; 32];

    // Simulate 3 autonomous nodes operating offline during a network partition
    let mut node1 = LocalFirstSyncEngine::new(1, 1000);
    let mut node2 = LocalFirstSyncEngine::new(2, 1000);
    let mut node3 = LocalFirstSyncEngine::new(3, 1000);

    // Node 1 receives increments and decrements
    node1.counter_add(partition_id, 150);
    node1.counter_add(partition_id, -30);
    assert_eq!(node1.counter_value(&partition_id), 120);

    // Node 2 concurrently mutates partition
    node2.counter_add(partition_id, 200);
    node2.counter_add(partition_id, -50);
    assert_eq!(node2.counter_value(&partition_id), 150);

    // Node 3 concurrently mutates partition
    node3.counter_add(partition_id, 500);
    assert_eq!(node3.counter_value(&partition_id), 500);

    // Partition heals: Pairwise multi-way synchronization
    let c1 = node1.counters.get(&partition_id).unwrap().clone();
    let c2 = node2.counters.get(&partition_id).unwrap().clone();
    let c3 = node3.counters.get(&partition_id).unwrap().clone();

    // Node 1 merges 2 and 3
    node1.merge_counter(partition_id, &c2);
    node1.merge_counter(partition_id, &c3);

    // Node 2 merges 1 and 3
    node2.merge_counter(partition_id, &c1);
    node2.merge_counter(partition_id, &c3);

    // Node 3 merges 1 and 2
    node3.merge_counter(partition_id, &c1);
    node3.merge_counter(partition_id, &c2);

    // Theoretical expected value: (150 - 30) + (200 - 50) + 500 = 120 + 150 + 500 = 770
    assert_eq!(node1.counter_value(&partition_id), 770);
    assert_eq!(node2.counter_value(&partition_id), 770);
    assert_eq!(node3.counter_value(&partition_id), 770);

    // Deterministic state digests must be bit-for-bit identical across all 3 nodes
    let d1 = node1.counters.get(&partition_id).unwrap().digest();
    let d2 = node2.counters.get(&partition_id).unwrap().digest();
    let d3 = node3.counters.get(&partition_id).unwrap().digest();
    assert_eq!(d1, d2);
    assert_eq!(d2, d3);

    // Authenticated descriptor generation
    let desc1 = node1
        .generate_sync_descriptor([0x01; 32], partition_id, CrdtType::PnCounter, &auth_key)
        .unwrap();
    let desc2 = node2
        .generate_sync_descriptor([0x02; 32], partition_id, CrdtType::PnCounter, &auth_key)
        .unwrap();

    assert_eq!(desc1.delta_merkle_root, desc2.delta_merkle_root);
    assert!(desc1.verify_mac(&auth_key));
    assert!(desc2.verify_mac(&auth_key));
}

#[test]
fn integration_stage51_orset_concurrent_add_remove_convergence() {
    let partition_id = [0x52u8; 32];

    let mut peer_a = LocalFirstSyncEngine::new(10, 2000);
    let mut peer_b = LocalFirstSyncEngine::new(20, 2000);

    let tag_a1 = [0xA1u8; 16];
    let tag_a2 = [0xA2u8; 16];
    let tag_b1 = [0xB1u8; 16];

    // Peer A adds "tool_camera" and "tool_radar"
    peer_a.set_insert(partition_id, "tool_camera".to_string(), tag_a1);
    peer_a.set_insert(partition_id, "tool_radar".to_string(), tag_a2);

    // Initial sync from A to B
    let set_a_initial = peer_a.sets.get(&partition_id).unwrap().clone();
    peer_b.merge_set(partition_id, &set_a_initial);
    assert!(peer_b.set_contains(&partition_id, "tool_camera"));
    assert!(peer_b.set_contains(&partition_id, "tool_radar"));

    // Concurrent split-brain operations:
    // Peer A removes "tool_camera" (tombstones tag_a1)
    peer_a.set_remove(partition_id, "tool_camera");
    assert!(!peer_a.set_contains(&partition_id, "tool_camera"));

    // Peer B concurrently re-adds "tool_camera" with new tag_b1
    peer_b.set_insert(partition_id, "tool_camera".to_string(), tag_b1);
    assert!(peer_b.set_contains(&partition_id, "tool_camera"));

    // Reconcile partition: Add-Wins semantics guarantees "tool_camera" is retained
    let set_a_mutated = peer_a.sets.get(&partition_id).unwrap().clone();
    let set_b_mutated = peer_b.sets.get(&partition_id).unwrap().clone();

    peer_a.merge_set(partition_id, &set_b_mutated);
    peer_b.merge_set(partition_id, &set_a_mutated);

    assert!(peer_a.set_contains(&partition_id, "tool_camera"));
    assert!(peer_b.set_contains(&partition_id, "tool_camera"));
    assert!(peer_a.set_contains(&partition_id, "tool_radar"));
    assert!(peer_b.set_contains(&partition_id, "tool_radar"));
}

#[test]
fn integration_stage51_merkle_dag_reconciliation_and_176_byte_wire_tampering() {
    let auth_key = [0x88u8; 32];
    let partition_id = [0x53u8; 32];

    let mut dag_a = MerkleDagSync::new();
    let mut dag_b = MerkleDagSync::new();

    // Node A creates genesis node
    let n1 = MerkleDagNode::new(vec![], [0x01; 32], 100);
    let id1 = n1.node_id;
    dag_a.insert_node(n1.clone());
    dag_b.insert_node(n1);

    // Node A adds n2
    let n2 = MerkleDagNode::new(vec![id1], [0x02; 32], 110);
    let id2 = n2.node_id;
    dag_a.insert_node(n2.clone());

    // Node B identifies that it is missing n2
    let missing = dag_a.find_missing_nodes(&dag_b.root_heads);
    assert_eq!(missing, vec![id2]);

    // Node B incorporates missing node
    dag_b.insert_node(n2);
    assert_eq!(dag_a.compute_dag_root(), dag_b.compute_dag_root());

    // Wire descriptor verification
    let desc = SyncSessionDescriptor::new_signed(
        [0x99; 32],
        partition_id,
        42,
        1500,
        2,
        80,
        [0xCC; 8],
        CrdtType::MerkleDag,
        dag_a.compute_dag_root(),
        &auth_key,
    );

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), SyncSessionDescriptor::WIRE_LEN);
    assert_eq!(wire.len(), 176);

    let decoded = SyncSessionDescriptor::from_wire_bytes(&wire).expect("valid wire slice");
    assert_eq!(decoded.delta_merkle_root, dag_a.compute_dag_root());
    assert!(decoded.verify_mac(&auth_key));

    // Tamper test: Corrupt vector clock epoch
    let mut corrupt_wire = wire;
    corrupt_wire[68] ^= 0x01;
    let decoded_tamper = SyncSessionDescriptor::from_wire_bytes(&corrupt_wire).unwrap();
    assert!(!decoded_tamper.verify_mac(&auth_key));
}
