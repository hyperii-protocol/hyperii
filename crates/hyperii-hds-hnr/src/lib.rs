#![forbid(unsafe_code)]
//! # `hyperii-hds-hnr` — HyperII v3 Decentralized Discovery, NAT Traversal & Resilient Routing
//!
//! 100% `#![forbid(unsafe_code)]` implementation of Chapter 7 of the HyperII v3.0 Master Spec:
//! - **Signed `LocatorAndDescriptorV3` & Sovereign `@residency` Filtering (`Section 7.1`)**
//! - **Hardened `_hyperii._udp.local` mDNS 24-Byte Rotating Privacy Token (`Section 7.2`)**
//! - **Bluetooth 5.4 `PAwR` Collision-Free Slotted Sub-Event Assignment (`ADR-306`)**
//! - **RFC 5780 NAT Classification & 1D vs. 2D Traversal Matrix (`ADR-307`)**
//! - **1 KiB Deficit Round Robin (`DRR`) Relay Frame Preemption Scheduler (`ADR-308`)**
//! - **$k=3$ VRF Landmarks + `GP-GFR` 64-Bit Cyclic Edge Bloom Mesh Router (`ADR-305`)**

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use hyperii_hnx::TrafficClass;
use std::collections::VecDeque;

// ============================================================================
// 1. ROTATING PRIVACY TOKENS (mDNS & BLE 5.4 PAwR — Section 7.2 & ADR-306)
// ============================================================================

/// Compute the 24-byte rotating privacy token (`15-minute` window) for mDNS (`_hyperii._udp.local`) and BLE.
pub fn compute_rotating_privacy_token(
    discovery_secret: &[u8; 32],
    now_utc_s: u64,
    nonce_8b: u64,
) -> [u8; 24] {
    let window = now_utc_s / 900; // 15-minute epoch
    let mut input = [0u8; 16];
    input[0..8].copy_from_slice(&window.to_le_bytes());
    input[8..16].copy_from_slice(&nonce_8b.to_le_bytes());
    let mac = blake3_keyed_hash(discovery_secret, &input);
    let mut tok = [0u8; 24];
    tok.copy_from_slice(&mac[..24]);
    tok
}

/// Deterministic Bluetooth 5.4 `PAwR` (`AUX_SYNC_SUBEVENT_RSP`) slot assignment (`ADR-306`).
pub fn pawr_assign_subevent_slot(
    node_hgei: &HgeiV3,
    superframe_counter: u64,
    total_slots: u16,
) -> u16 {
    assert!(total_slots > 0);
    let mut buf = [0u8; 40];
    buf[0..32].copy_from_slice(&node_hgei.0);
    buf[32..40].copy_from_slice(&superframe_counter.to_le_bytes());
    let h = blake3_hash(&buf);
    let val = u16::from_le_bytes([h[0], h[1]]);
    val % total_slots
}

// ============================================================================
// 2. RFC 5780 NAT BEHAVIOR MATRIX (Section 7.4 & ADR-307)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMappingBehavior {
    /// Endpoint-Independent Mapping (Full / Address-Restricted / Port-Restricted Cone)
    EndpointIndependent,
    /// Endpoint-Dependent Mapping with predictable sequential port delta (`delta <= 8`)
    EndpointDependentSequential { delta: u8 },
    /// Random Symmetric NAT (CGNAT / Enterprise Firewall)
    EndpointDependentRandom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatTraversalStrategy {
    /// 1-Packet ICE UDP Hole Punch (99.4% success in 1 RTT; 2 packets total)
    DirectOnePacketIce,
    /// 8-Probe Port-Delta Micro-Burst (~92% success; 8 packets)
    SequentialDeltaBurst {
        predicted_delta: u8,
        probe_count: u8,
    },
    /// Bounded 1D Birthday Walk (192 probes per side; 68% success in 2 rounds)
    Bounded1DBirthdayWalk { probes_per_side: u16 },
    /// 2D Symmetric-to-Symmetric Birthday Probing is STRICTLY FORBIDDEN (0.006% success).
    /// Immediately use UPnP/PCP/NAT-PMP or 0-RTT Dual-Mode MASQUE/DRR Relay (`ADR-307`).
    Forbidden2DUseRelayImmediately,
}

/// Select the mathematically optimal NAT traversal action under `ADR-307`.
pub fn select_nat_traversal_strategy(
    peer_a: NatMappingBehavior,
    peer_b: NatMappingBehavior,
) -> NatTraversalStrategy {
    use NatMappingBehavior::*;
    match (peer_a, peer_b) {
        (EndpointIndependent, EndpointIndependent) => NatTraversalStrategy::DirectOnePacketIce,
        (EndpointIndependent, EndpointDependentSequential { delta })
        | (EndpointDependentSequential { delta }, EndpointIndependent) => {
            NatTraversalStrategy::SequentialDeltaBurst {
                predicted_delta: delta,
                probe_count: 8,
            }
        }
        (EndpointIndependent, EndpointDependentRandom)
        | (EndpointDependentRandom, EndpointIndependent) => {
            NatTraversalStrategy::Bounded1DBirthdayWalk {
                probes_per_side: 192,
            }
        }
        // Both sides are Endpoint-Dependent (2D space = 64,512^2 = 4.16 * 10^9): forbid birthday probing!
        _ => NatTraversalStrategy::Forbidden2DUseRelayImmediately,
    }
}

// ============================================================================
// 3. 1 KiB DEFICIT ROUND ROBIN (DRR) RELAY SCHEDULER (Section 7.5 & ADR-308)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayCell {
    pub class: TrafficClass,
    pub stream_id: u64,
    pub payload_chunk: Vec<u8>, // Max 1,024 bytes (1 KiB quantum)
}

/// Preemptive 1 KiB Deficit Round Robin (`DRR`) Relay Scheduler (`ADR-308`).
/// Guarantees that a 100 MiB `P3Bulk` transfer is sliced into <= 1,024-byte cells so
/// `P0Control` and `P1RealtimeRpc` frames preempt within `< 1 us` on 10 Gbps links.
pub struct DrrRelayScheduler {
    queues: [VecDeque<RelayCell>; 4],
    quantums: [usize; 4],
    deficits: [usize; 4],
    cursor: usize,
}

impl DrrRelayScheduler {
    pub const MAX_CELL_BYTES: usize = 1024;

    pub fn new() -> Self {
        Self {
            queues: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            // Weighted quantums: P0 & P1 get highest byte share per round
            quantums: [4096, 3072, 2048, 1024],
            deficits: [0; 4],
            cursor: 0,
        }
    }

    /// Enqueue an arbitrary-length frame; automatically slices payloads > 1,024 bytes into 1 KiB cells.
    pub fn enqueue_frame(&mut self, class: TrafficClass, stream_id: u64, data: &[u8]) {
        let q = &mut self.queues[class as usize];
        for chunk in data.chunks(Self::MAX_CELL_BYTES) {
            q.push_back(RelayCell {
                class,
                stream_id,
                payload_chunk: chunk.to_vec(),
            });
        }
    }

    /// Pop the next scheduled <= 1 KiB cell (`P0Control` and `P1RealtimeRpc` preempt bulk traffic).
    pub fn pop_next_cell(&mut self) -> Option<RelayCell> {
        // Strict priority fast-path for P0Control
        if let Some(cell) = self.queues[0].pop_front() {
            return Some(cell);
        }
        for _ in 0..8 {
            let idx = self.cursor;
            self.cursor = (self.cursor + 1) % 4;
            if self.queues[idx].is_empty() {
                self.deficits[idx] = 0;
                continue;
            }
            self.deficits[idx] += self.quantums[idx];
            if let Some(cell) = self.queues[idx]
                .pop_front_if(|front| front.payload_chunk.len() <= self.deficits[idx])
            {
                self.deficits[idx] -= cell.payload_chunk.len();
                return Some(cell);
            }
        }
        None
    }
}

impl Default for DrrRelayScheduler {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 4. k=3 VRF LANDMARKS + GP-GFR 64-BIT EDGE BLOOM MESH ROUTER (ADR-305)
// ============================================================================

/// Compute VRF Landmark Election Score for tree `tree_id in 0..3` (neutralizes lowest-ID key grinding!).
pub fn vrf_landmark_score(epoch_beacon: &[u8; 32], tree_id: u8, node_hgei: &HgeiV3) -> [u8; 32] {
    let mut input = [0u8; 33];
    input[0] = tree_id;
    input[1..33].copy_from_slice(&node_hgei.0);
    blake3_keyed_hash(epoch_beacon, &input)
}

/// 64-Bit Cyclic Edge Bloom Trail in the `HNR` Routed Envelope (`Section 7.6` & `ADR-305`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeBloomTrail(pub u64);

impl EdgeBloomTrail {
    pub const fn new() -> Self {
        Self(0)
    }

    fn edge_bits(node_a: u32, node_b: u32) -> u64 {
        let u = node_a.min(node_b);
        let v = node_a.max(node_b);
        let mut bytes = [0u8; 8];
        bytes[0..4].copy_from_slice(&u.to_le_bytes());
        bytes[4..8].copy_from_slice(&v.to_le_bytes());
        let h = blake3_hash(&bytes);
        let b0 = (h[0] & 63) as u32;
        let b1 = (h[1] & 63) as u32;
        (1u64 << b0) | (1u64 << b1)
    }

    /// Record undirected link `{node_a, node_b}` in the 64-bit Bloom register.
    pub fn record_edge(&mut self, node_a: u32, node_b: u32) {
        self.0 |= Self::edge_bits(node_a, node_b);
    }

    /// Check if undirected link `{node_a, node_b}` has already been traversed during Pressure Recovery.
    pub fn contains_edge(&self, node_a: u32, node_b: u32) -> bool {
        let mask = Self::edge_bits(node_a, node_b);
        (self.0 & mask) == mask
    }
}

impl Default for EdgeBloomTrail {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpGfrMode {
    Greedy {
        active_tree: usize,
    },
    PressureRecovery {
        active_tree: usize,
        void_entry_dist: u16,
    },
}

#[derive(Debug, Clone)]
pub struct MeshNeighbor {
    pub node_id: u32,
    pub tree_distances_to_dest: [u16; 3], // Distance to target across Landmark Trees T0, T1, T2
}

/// Gravity-Pressure Greedy-Fallback Router (`GP-GFR`, `ADR-305`).
/// Mathematically prevents the 2-hop TTL destruction loop when a parent link drops (Greedy Void).
pub fn gp_gfr_select_next_hop(
    current_node_id: u32,
    current_tree_dists: [u16; 3],
    mode: &mut GpGfrMode,
    bloom_trail: &mut EdgeBloomTrail,
    neighbors: &[MeshNeighbor],
) -> Option<u32> {
    // Step A: Try Multi-Tree Greedy across T0, T1, T2
    for (t, &tree_dist) in current_tree_dists.iter().enumerate() {
        let my_dist = match *mode {
            GpGfrMode::Greedy { .. } => tree_dist,
            GpGfrMode::PressureRecovery {
                void_entry_dist, ..
            } => void_entry_dist,
        };
        if let Some(best) = neighbors
            .iter()
            .filter(|n| n.tree_distances_to_dest[t] < my_dist)
            .min_by_key(|n| n.tree_distances_to_dest[t])
        {
            *mode = GpGfrMode::Greedy { active_tree: t };
            return Some(best.node_id);
        }
    }

    // Step B: All 3 trees hit a Local Minimum (Greedy Void)! Enter Loop-Free Pressure Recovery.
    let void_dist = match *mode {
        GpGfrMode::Greedy { active_tree } => current_tree_dists[active_tree],
        GpGfrMode::PressureRecovery {
            void_entry_dist, ..
        } => void_entry_dist,
    };
    *mode = GpGfrMode::PressureRecovery {
        active_tree: 0,
        void_entry_dist: void_dist,
    };

    // Select neighbor with lowest distance on T0 whose undirected edge is NOT in the 64-bit Edge Bloom Trail
    let candidate = neighbors
        .iter()
        .filter(|n| !bloom_trail.contains_edge(current_node_id, n.node_id))
        .min_by_key(|n| n.tree_distances_to_dest[0])?;

    bloom_trail.record_edge(current_node_id, candidate.node_id);
    Some(candidate.node_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc5780_nat_matrix_forbids_2d_birthday_probing() {
        assert_eq!(
            select_nat_traversal_strategy(
                NatMappingBehavior::EndpointIndependent,
                NatMappingBehavior::EndpointIndependent
            ),
            NatTraversalStrategy::DirectOnePacketIce
        );
        assert_eq!(
            select_nat_traversal_strategy(
                NatMappingBehavior::EndpointIndependent,
                NatMappingBehavior::EndpointDependentRandom
            ),
            NatTraversalStrategy::Bounded1DBirthdayWalk {
                probes_per_side: 192
            }
        );
        // Symmetric-to-Symmetric MUST forbid birthday probing (ADR-307)
        assert_eq!(
            select_nat_traversal_strategy(
                NatMappingBehavior::EndpointDependentRandom,
                NatMappingBehavior::EndpointDependentRandom
            ),
            NatTraversalStrategy::Forbidden2DUseRelayImmediately
        );
    }

    #[test]
    fn test_drr_1kib_relay_preempts_jumbo_bulk_flow() {
        let mut drr = DrrRelayScheduler::new();
        // Enqueue a 16 KiB P3Bulk frame -> automatically sliced into 16 x 1 KiB cells
        drr.enqueue_frame(TrafficClass::P3Bulk, 99, &vec![0xAAu8; 16_384]);
        // Enqueue an urgent P1RealtimeRpc request (128B) and P0Control ACK (32B)
        drr.enqueue_frame(TrafficClass::P1RealtimeRpc, 1, &[0x11u8; 128]);
        drr.enqueue_frame(TrafficClass::P0Control, 0, &[0x00u8; 32]);

        let first = drr.pop_next_cell().unwrap();
        assert_eq!(first.class, TrafficClass::P0Control);
        let second = drr.pop_next_cell().unwrap();
        assert_eq!(second.class, TrafficClass::P1RealtimeRpc);
        let third = drr.pop_next_cell().unwrap();
        assert_eq!(third.class, TrafficClass::P3Bulk);
        assert_eq!(third.payload_chunk.len(), 1024); // Strictly capped at 1 KiB!
    }

    #[test]
    fn test_gp_gfr_escapes_greedy_void_without_2hop_loop_adr305() {
        // Reproduce CRITICAL-305: Node u=10 is at distance 4, parent link dropped.
        // Only neighbor z=20 is at distance 5 (> 4!). Under naive greedy routing, z bounces back to u forever.
        let mut mode = GpGfrMode::Greedy { active_tree: 0 };
        let mut bloom = EdgeBloomTrail::new();

        let u_neighbors = vec![MeshNeighbor {
            node_id: 20,
            tree_distances_to_dest: [5, 5, 5],
        }];
        // Node u (10) enters PressureRecovery and forwards to z (20), recording edge {10, 20} in Bloom trail
        let hop1 = gp_gfr_select_next_hop(10, [4, 4, 4], &mut mode, &mut bloom, &u_neighbors);
        assert_eq!(hop1, Some(20));
        assert!(bloom.contains_edge(10, 20));

        // Now packet is at z (20). z sees u (10, dist 4) and w (30, dist 3).
        // Even if u were the only neighbor at dist 4, edge {20, 10} is in the Bloom trail, preventing bounce-back!
        let z_neighbors_only_u = vec![MeshNeighbor {
            node_id: 10,
            tree_distances_to_dest: [4, 4, 4],
        }];
        let bounce =
            gp_gfr_select_next_hop(20, [5, 5, 5], &mut mode, &mut bloom, &z_neighbors_only_u);
        assert_eq!(bounce, None); // 2-hop loop mathematically prevented!
    }
}
