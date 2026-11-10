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

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use hyperii_hnx::TrafficClass;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub mod federation;
pub use federation::{
    AnycastPoP, AnycastRouteDecision, CloudProvider, FederatedEdgeMesh, FederationError,
    FederationPeeringLease, GeoCoordinate, MeshTelemetrySnapshot, RouteType,
};

pub mod geo_consensus;
pub use geo_consensus::{
    GeoConsensusError, GeoConsensusMesh, GlobalCommitReceipt, PartitionStatus,
    RegionalBatchCheckpoint, RegionalSubSwarm,
};

pub mod archive;
pub use archive::{
    ArchiveAuditReport, ArchiveError, ArchiveShardManifest, ArchivedChunk,
    QuantumResilientArchiveEngine, ARCHIVE_CHUNK_SIZE, DOMAIN_ARCHIVE_CHUNK,
    DOMAIN_ARCHIVE_MANIFEST,
};

pub mod topology_forecast;
pub use topology_forecast::{
    EvictionReason, ForecastError, LinkQualityFilter, ManagedRouteEntry, PredictiveTopologyEngine,
    RouteHealthStatus, TopologyForecastDescriptor, DOMAIN_TOPOLOGY_FORECAST, FORECAST_MAGIC,
};

pub mod dtn_bundle;
pub use dtn_bundle::{
    CustodyReceipt, CustodyTransferStatus, DtnBundleDescriptor, DtnCustodyRouter, DtnError,
    DtnPriorityClass, SleepSchedule, DOMAIN_DTN_BUNDLE, DTN_MAGIC,
};

pub mod path_policy;
pub use path_policy::{
    compute_path_merkle_root, CarbonEfficiencyTier, JurisdictionClass, PathCandidate, PathHopToken,
    PolicyAwareRouter, PolicyError, PolicyRoutingDescriptor, DOMAIN_PATH_HOP, DOMAIN_PATH_POLICY,
    PATH_POLICY_MAGIC,
};

pub mod orbital;
pub use orbital::{
    IslLaserMesh, OrbitalEphemerisPropagator, OrbitalError, OrbitalRoutingDescriptor,
    SpaceGroundHandoverManager, DOMAIN_ORBITAL_ROUTING, FLAG_DOPPLER_COMPENSATED,
    FLAG_HANDOVER_PENDING, FLAG_ISL_AFT_ACTIVE, FLAG_ISL_FORWARD_ACTIVE, FLAG_ISL_PORT_ACTIVE,
    FLAG_ISL_STARBOARD_ACTIVE, ORBITAL_ROUTING_MAGIC, SPEED_OF_LIGHT_M_S,
};

pub mod ble_pawr;
pub use ble_pawr::{
    BlePawrDescriptor, L2capChannelEngine, PawrCoordinator, PawrError, PawrMeshNode,
    PawrSlotAssignment, PawrSubeventConfig, BLE_PAWR_MAGIC, DOMAIN_BLE_PAWR,
    FLAG_L2CAP_COC_ESTABLISHED, FLAG_PAWR_COORDINATOR_ACTIVE, FLAG_SLOT_ASSIGNMENT_VERIFIED,
    FLAG_UNCHAINED_BEACON_VALID, HYPERII_BLE_L2CAP_PSM, UNCHAINED_BEACON_LEN,
    WIRE_LEN as BLE_PAWR_WIRE_LEN,
};

pub mod iot_lifecycle;
pub use iot_lifecycle::{
    IndustrialIotLifecycleDescriptor, IotDiscoveryResult, IotLifecycleEngine, IotLifecycleError,
    MaheFlightChunk, SoaTelemetryBatch, DOMAIN_IOT_LIFECYCLE, FLAG_MAHE_HANDSHAKE_VERIFIED,
    FLAG_PAWR_DISCOVERED, FLAG_SOA_TELEMETRY_INGESTED, FLAG_TREE_KES_OFFLINE_VALID,
    IOT_BLE_L2CAP_PSM, IOT_LIFECYCLE_MAGIC, MAHE_TOTAL_FLIGHT_BYTES,
    WIRE_LEN as IOT_LIFECYCLE_WIRE_LEN,
};

pub mod satellite_walkthrough;
pub use satellite_walkthrough::{
    SatelliteDtnLifecycleDescriptor, SatelliteError, SatelliteWalkthroughEngine,
    DOMAIN_SATELLITE_DTN, FLAG_DOPPLER_COMPENSATED as FLAG_SAT_DOPPLER_COMPENSATED,
    FLAG_DTN_CUSTODY_ACCEPTED, FLAG_GROUND_DOWNLINK_VERIFIED, FLAG_ISL_CROSSLINK_ROUTED,
    SATELLITE_DTN_MAGIC, WIRE_LEN as SATELLITE_DTN_WIRE_LEN,
};

pub mod mesh_self_healing;
pub use mesh_self_healing::{
    MeshSelfHealingDescriptor, MeshSelfHealingEngine, MeshSelfHealingError, DOMAIN_SELF_HEALING,
    FLAG_BYZANTINE_SLASHED, FLAG_QUORUM_RESHARDED, FLAG_REPUTATION_MONITORED, FLAG_VOID_HEALED,
    SELF_HEALING_MAGIC, WIRE_LEN as SELF_HEALING_WIRE_LEN,
};

pub mod intent_routing;
pub use intent_routing::{
    CandidateRelayBid, IntentRoutingDescriptor, IntentRoutingEngine, IntentRoutingError,
    IntentRoutingPolicy, DOMAIN_INTENT_ROUTING, FLAG_INTENT_DECOMPOSED, FLAG_ROUTE_ACTIVE,
    FLAG_SLA_LEASE_LATCHED, FLAG_VCG_AUCTION_SETTLED, INTENT_ROUTING_MAGIC,
    JURISDICTION_APAC_STRICT, JURISDICTION_EU_GDPR, JURISDICTION_GLOBAL_NEUTRAL,
    JURISDICTION_US_FEDRAMP, WIRE_LEN as INTENT_ROUTING_WIRE_LEN,
};

pub mod cross_shard;
pub use cross_shard::{
    CrossShardError, CrossShardSettlementDescriptor, CrossShardSettlementEngine, ShardPrepareVote,
    CROSS_SHARD_MAGIC, DOMAIN_CROSS_SHARD, FLAG_FROST_COORDINATED, FLAG_SETTLEMENT_COMMITTED,
    FLAG_SHARDS_PREPARED, FLAG_VECTOR_LOCKED, MAX_SETTLEMENT_LATENCY_NS,
    WIRE_LEN as CROSS_SHARD_WIRE_LEN,
};

pub mod asymmetric_smr;
pub use asymmetric_smr::{
    compute_smr_mac, AsymmetricSmrDescriptor, AsymmetricSmrEngine, AsymmetricSmrError,
    ASYMMETRIC_SMR_MAGIC, ASYMMETRIC_SMR_WIRE_LEN, DOMAIN_ASYMMETRIC_SMR,
    FLAG_ALL_COMPLETED as FLAG_SMR_ALL_COMPLETED, FLAG_CONSENSUS_LATCHED, FLAG_DAG_BATCH_PROPOSED,
    FLAG_LINEAR_ORDER_COMMITTED, FLAG_STAKE_QUORUM_CERTIFIED, MAX_SMR_LATENCY_NS,
    MIN_QUORUM_WEIGHT_BPS, TOTAL_STAKE_BASIS_POINTS,
};

pub mod onion_mixnet;
pub use onion_mixnet::{
    compute_onion_mixnet_mac, OnionMixnetDescriptor, OnionMixnetEngine, OnionMixnetError,
    DOMAIN_ONION_MIXNET, FLAG_ALL_COMPLETED as FLAG_MIXNET_ALL_COMPLETED, FLAG_COVER_MIXED,
    FLAG_ONION_ENCAPSULATED, FLAG_REPLAY_TAGGED, FLAG_TERMINAL_LATCHED, MAX_MIXNET_LATENCY_NS,
    MIN_MIX_HOP_COUNT, ONION_MIXNET_MAGIC, ONION_MIXNET_WIRE_LEN, STANDARD_CELL_SIZE_BYTES,
};

pub mod proof_of_transit;
pub use proof_of_transit::{
    ProofOfTransitDescriptor, ProofOfTransitEngine, ProofOfTransitError,
    FLAG_ALL_COMPLETED as FLAG_POT_ALL_COMPLETED, FLAG_SLA_COMPLIANT, FLAG_TRANSIT_LATCHED,
    FLAG_WITNESS_ACCUMULATED, FLAG_ZK_PATH_VERIFIED, MAX_TRANSIT_LATENCY_NS, MIN_TRANSIT_HOP_COUNT,
    POT_JURISDICTION_APAC_CROSSBORDER, POT_JURISDICTION_EU_GDPR, POT_JURISDICTION_GLOBAL_SLA_TIER1,
    POT_JURISDICTION_US_FEDRAMP, PROOF_OF_TRANSIT_DOMAIN, PROOF_OF_TRANSIT_MAGIC,
    PROOF_OF_TRANSIT_WIRE_LEN,
};

pub mod autonomous_peering;
pub use autonomous_peering::{
    AutonomousPeeringDescriptor, AutonomousPeeringEngine, AutonomousPeeringError,
    AUTONOMOUS_PEERING_MAGIC, AUTONOMOUS_PEERING_WIRE_LEN, DOMAIN_AUTONOMOUS_PEERING,
    FLAG_ANTI_LOOP_CHECKED, FLAG_PATH_VECTOR_EVALUATED,
    FLAG_SESSION_INITIATED as FLAG_PEERING_SESSION_INITIATED,
    FLAG_SETTLEMENT_LATCHED as FLAG_PEERING_SETTLEMENT_LATCHED, MAX_PEERING_LATENCY_NS,
    PEERING_JURISDICTION_APAC_CROSSBORDER, PEERING_JURISDICTION_EU_GDPR,
    PEERING_JURISDICTION_GLOBAL, PEERING_JURISDICTION_US_FEDRAMP,
};

pub mod partition_healing;
pub use partition_healing::{
    PartitionHealingDescriptor, PartitionHealingEngine, PartitionHealingError,
    DOMAIN_PARTITION_HEALING, FLAG_PARTITION_CUT_DETECTED, FLAG_QUORUM_COALESCED,
    FLAG_RECONNECTION_RECONCILED, FLAG_SETTLEMENT_LATCHED as FLAG_HEALING_SETTLEMENT_LATCHED,
    MAX_HEALING_LATENCY_NS, PARTITION_HEALING_MAGIC, PARTITION_HEALING_WIRE_LEN,
};

pub mod traffic_chaff;
pub use traffic_chaff::{
    TrafficChaffDescriptor, TrafficChaffEngine, TrafficChaffError, DOMAIN_TRAFFIC_CHAFF,
    FLAG_BOUNCE_ROUTE_COMMITTED, FLAG_CHAFF_INJECTED, FLAG_CONSTANT_RATE_ENFORCED,
    FLAG_SETTLEMENT_LATCHED as FLAG_CHAFF_SETTLEMENT_LATCHED, MAX_TRAFFIC_CHAFF_LATENCY_NS,
    STRATEGY_CONSTANT_FRAME_CHURN, STRATEGY_DECORRELATED_SPLIT, STRATEGY_RANDOM_WALK,
    TRAFFIC_CHAFF_MAGIC, TRAFFIC_CHAFF_WIRE_LEN,
};

pub mod subsea_mesh;
pub use subsea_mesh::{
    SubseaMeshDescriptor, SubseaMeshEngine, SubseaMeshError, SubseaRelayHopEntry,
    ThermoclineLayerSample, DOMAIN_SUBSEA_MESH, FLAG_ACOUSTIC_HOPS_ROUTED,
    FLAG_ALL_SUBSEA_MESH_STAGES, FLAG_REVERBERATION_BOUND_VERIFIED, FLAG_SUBSEA_SETTLEMENT_LATCHED,
    FLAG_THERMOCLINE_PROFILED, MAX_MULTIPATH_DELAY_SPREAD_US, MAX_SOUND_SPEED_MPS,
    MAX_SUBSEA_MESH_LATENCY_NS, MEDIUM_BLUE_GREEN_OPTICAL, MEDIUM_HYBRID_ACOUSTIC_OPTICAL,
    MEDIUM_HYDRO_ACOUSTIC_SONAR, MEDIUM_MAGNETO_INDUCTIVE_ULF, MIN_SOUND_SPEED_MPS,
    SUBSEA_MESH_MAGIC, SUBSEA_MESH_WIRE_LEN,
};

pub mod quantum_entanglement_routing;
pub use quantum_entanglement_routing::{
    BellSwapRepeaterReceipt, ElementaryEprLinkEntry, QuantumEntanglementDescriptor,
    QuantumEntanglementEngine, QuantumEntanglementError, DOMAIN_QUANTUM_ENTANGLEMENT,
    FLAG_ALL_QUANTUM_ENTANGLEMENT_STAGES, FLAG_BELL_SWAPPING_EXECUTED,
    FLAG_ENTANGLEMENT_SETTLEMENT_LATCHED, FLAG_EPR_LINKS_PURIFIED, FLAG_PAULI_FRAME_VERIFIED,
    MAX_BELL_FIDELITY_PERMILLE, MAX_CHSH_CORRELATION_MILLI, MAX_DECOHERENCE_WINDOW_US,
    MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS, MIN_BELL_FIDELITY_PERMILLE, MIN_CHSH_CORRELATION_MILLI,
    QUANTUM_ENTANGLEMENT_MAGIC, QUANTUM_ENTANGLEMENT_WIRE_LEN,
    REPEATER_GENERATION_1G_HERALDED_PURIFICATION, REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
    REPEATER_GENERATION_3G_ONE_WAY_CLUSTER_STATE, REPEATER_HYBRID_SATELLITE_FIBER_BELL_SWAP,
};

pub mod stratospheric_haps;
pub use stratospheric_haps::{
    StratosphericHapsDescriptor, StratosphericHapsEngine, StratosphericHapsError,
    StratosphericWaypointEntry, TroposcatterDiversityBranchEntry, DOMAIN_STRATOSPHERIC_HAPS,
    FLAG_ALL_STRATOSPHERIC_HAPS_STAGES, FLAG_FADING_BOUNDS_VERIFIED,
    FLAG_HAPS_MESH_SETTLEMENT_LATCHED, FLAG_STATION_ENVELOPE_VERIFIED,
    FLAG_TROPOSCATTER_MRC_COMBINED, MAX_MULTIPATH_FADING_MARGIN_CB, MAX_STRATOSPHERIC_ALTITUDE_M,
    MAX_STRATOSPHERIC_HAPS_LATENCY_NS, MIN_MRC_COMBINED_SNR_CB, MIN_SOLAR_RESERVE_PERMILLE,
    MIN_STRATOSPHERIC_ALTITUDE_M, PLATFORM_HYBRID_LEO_HAPS_OPTICAL_RF,
    PLATFORM_SOLAR_STRATOSPHERIC_GLIDER, PLATFORM_STRATOSPHERIC_SUPERPRESSURE_AEROSTAT,
    PLATFORM_TROPOSCATTER_BLOS_QUAD_DIVERSITY, STRATOSPHERIC_HAPS_MAGIC,
    STRATOSPHERIC_HAPS_WIRE_LEN,
};

pub mod uwb_nanoranging;
pub use uwb_nanoranging::{
    CirLeadingEdgeTapEntry, DsTwrTimestampEntry, UwbNanorangingDescriptor, UwbNanorangingEngine,
    UwbNanorangingError, DOMAIN_UWB_NANORANGING, DOMAIN_UWB_NANORANGING_STR,
    FLAG_ALL_UWB_NANORANGING_STAGES, FLAG_MULTIPATH_CIR_VERIFIED, FLAG_PHASE_AOA_RESOLVED,
    FLAG_TWO_WAY_RANGED, FLAG_UWB_MESH_LATCHED, MAX_AZIMUTH_CDEG, MAX_CLOCK_DRIFT_PPB,
    MAX_DISTANCE_MM, MAX_ELEVATION_CDEG, MAX_TOF_PICOSECONDS, MAX_UWB_LATENCY_NS, MIN_AZIMUTH_CDEG,
    MIN_CIR_LEADING_EDGE_PERMILLE, MIN_DISTANCE_MM, MIN_ELEVATION_CDEG, MIN_TOF_PICOSECONDS,
    PROFILE_CHIRP_SPREAD_SPECTRUM, PROFILE_IEEE_802_15_4Z_BPRF, PROFILE_IEEE_802_15_4Z_HPRF,
    PROFILE_SUB_TERAHERTZ_PULSED, UWB_NANORANGING_MAGIC, UWB_NANORANGING_VERSION,
    UWB_NANORANGING_WIRE_LEN,
};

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

// ============================================================================
// 5. SPHINX / ONION MULTI-HOP ENCRYPTED ROUTING (Stage 30)
// ============================================================================

/// Number of bytes in a single onion routing hop header.
pub const ONION_HOP_HEADER_LEN: usize = 64;

/// Maximum number of hops supported in a single onion packet envelope.
pub const MAX_ONION_HOPS: usize = 4;

/// Fixed length of the routing envelope (4 hops * 64B = 256B).
pub const ONION_ROUTING_ENVELOPE_LEN: usize = ONION_HOP_HEADER_LEN * MAX_ONION_HOPS;

/// Outcome of peeling an onion layer at a relay or destination node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeeledHop {
    /// Relay must forward to an intermediate next hop.
    Forward {
        /// Target HGEI of next hop relay.
        next_hgei: HgeiV3,
        /// IPv4 address of next hop.
        next_ip: [u8; 4],
        /// UDP port of next hop.
        next_port: u16,
        /// Peeled onion packet to transmit to next hop.
        next_packet: OnionPacket,
    },
    /// This node is the final destination for the packet.
    Terminal {
        /// Fully decrypted inner application payload.
        payload: Vec<u8>,
    },
}

/// Errors occurring during onion packet validation or peeling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionError {
    /// Routing header buffer is smaller than the required fixed envelope.
    EnvelopeTruncated,
    /// Hop MAC authentication failed (tampered packet or incorrect key).
    InvalidHopMac,
    /// Loop detected in EdgeBloomTrail.
    LoopDetected,
}

/// Multi-hop layered encrypted packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionPacket {
    /// Ephemeral public key / salt used for per-hop key derivation.
    pub ephemeral_key: [u8; 32],
    /// Fixed-size encrypted routing envelope (256 bytes).
    pub routing_envelope: Vec<u8>,
    /// Layered encrypted application payload.
    pub payload: Vec<u8>,
}

impl OnionPacket {
    /// Serializes the onion packet into a contiguous wire buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(32 + 4 + self.routing_envelope.len() + 4 + self.payload.len());
        out.extend_from_slice(&self.ephemeral_key);
        out.extend_from_slice(&(self.routing_envelope.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.routing_envelope);
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Deserializes an onion packet from wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, OnionError> {
        if bytes.len() < 32 + 4 + 4 {
            return Err(OnionError::EnvelopeTruncated);
        }
        let mut ephemeral_key = [0u8; 32];
        ephemeral_key.copy_from_slice(&bytes[0..32]);

        let env_len = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]) as usize;
        let mut cursor = 36;
        if bytes.len() < cursor + env_len + 4 {
            return Err(OnionError::EnvelopeTruncated);
        }
        let routing_envelope = bytes[cursor..cursor + env_len].to_vec();
        cursor += env_len;

        let payload_len = u32::from_le_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]) as usize;
        cursor += 4;
        if bytes.len() < cursor + payload_len {
            return Err(OnionError::EnvelopeTruncated);
        }
        let payload = bytes[cursor..cursor + payload_len].to_vec();

        Ok(Self {
            ephemeral_key,
            routing_envelope,
            payload,
        })
    }
}

/// Target node specification when constructing an onion route.
#[derive(Debug, Clone)]
pub struct OnionHopTarget {
    /// HGEI identity of the relay / target.
    pub target_hgei: HgeiV3,
    /// Known shared secret or pre-established KDF seed with this node.
    pub shared_secret: [u8; 32],
    /// IPv4 address to reach this node.
    pub ip: [u8; 4],
    /// UDP port to reach this node.
    pub port: u16,
}

fn blake3_stream_cipher(key: &[u8; 32], nonce: &[u8; 16], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(32).enumerate() {
        let mut block_input = [0u8; 24];
        block_input[0..16].copy_from_slice(nonce);
        block_input[16..24].copy_from_slice(&(i as u64).to_le_bytes());
        let mask = blake3_keyed_hash(key, &block_input);
        for (b, m) in chunk.iter_mut().zip(mask.iter()) {
            *b ^= *m;
        }
    }
}

fn blake3_mac_16(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mac = blake3_keyed_hash(key, data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    out
}

/// Constructs a layered Sphinx/Onion packet traversing the given hop route in sequence.
pub fn wrap_onion_packet(
    ephemeral_seed: &[u8; 32],
    hops: &[OnionHopTarget],
    inner_payload: &[u8],
) -> OnionPacket {
    assert!(!hops.is_empty(), "Onion route requires at least 1 hop");
    assert!(
        hops.len() <= MAX_ONION_HOPS,
        "Exceeded maximum onion hops (4)"
    );

    let ephemeral_key = blake3_derive_key("hyperii-hnr:ephemeral-key:v3", ephemeral_seed);

    let mut hop_keys: Vec<[u8; 32]> = Vec::with_capacity(hops.len());
    let mut mac_keys: Vec<[u8; 32]> = Vec::with_capacity(hops.len());
    for hop in hops {
        let mut key_mat = [0u8; 64];
        key_mat[0..32].copy_from_slice(&ephemeral_key);
        key_mat[32..64].copy_from_slice(&hop.shared_secret);
        hop_keys.push(blake3_derive_key("hyperii-hnr:onion-hop-enc:v3", &key_mat));
        mac_keys.push(blake3_derive_key("hyperii-hnr:onion-hop-mac:v3", &key_mat));
    }

    // Encrypt payload layer-by-layer backwards from destination to first hop
    let mut payload = inner_payload.to_vec();
    for hop_idx in (0..hops.len()).rev() {
        let mut nonce = [0u8; 16];
        nonce[0..8].copy_from_slice(&(hop_idx as u64).to_le_bytes());
        nonce[8..16].copy_from_slice(&ephemeral_key[0..8]);
        blake3_stream_cipher(&hop_keys[hop_idx], &nonce, &mut payload);
    }

    // Initialize 4 slots (each 64B) with deterministic padding
    let mut slots = vec![0u8; ONION_ROUTING_ENVELOPE_LEN];
    for i in 0..MAX_ONION_HOPS {
        let pad = blake3_keyed_hash(ephemeral_seed, &(i as u64).to_le_bytes());
        let pad2 = blake3_keyed_hash(ephemeral_seed, &((i + 10) as u64).to_le_bytes());
        let offset = i * ONION_HOP_HEADER_LEN;
        slots[offset..offset + 32].copy_from_slice(&pad);
        slots[offset + 32..offset + 64].copy_from_slice(&pad2);
    }

    // Populate each hop header into its corresponding slot
    for (hop_idx, _hop) in hops.iter().enumerate() {
        let is_terminal = hop_idx == hops.len() - 1;
        let next_hop = if is_terminal {
            (HgeiV3([0u8; 32]), [0u8; 4], 0u16)
        } else {
            (
                hops[hop_idx + 1].target_hgei,
                hops[hop_idx + 1].ip,
                hops[hop_idx + 1].port,
            )
        };

        let offset = hop_idx * ONION_HOP_HEADER_LEN;
        let mut hop_hdr = [0u8; ONION_HOP_HEADER_LEN];
        hop_hdr[16..48].copy_from_slice(&next_hop.0 .0);
        hop_hdr[48..52].copy_from_slice(&next_hop.1);
        hop_hdr[52..54].copy_from_slice(&next_hop.2.to_le_bytes());
        hop_hdr[54] = if is_terminal { 0x01 } else { 0x00 };

        // MAC computed over plaintext hop instructions [16..64] using this hop's MAC key
        let mac = blake3_mac_16(&mac_keys[hop_idx], &hop_hdr[16..64]);
        hop_hdr[0..16].copy_from_slice(&mac);

        slots[offset..offset + ONION_HOP_HEADER_LEN].copy_from_slice(&hop_hdr);
    }

    // Layer-by-layer backwards encryption across slots
    for hop_idx in (0..hops.len()).rev() {
        let mut nonce = [0u8; 16];
        nonce[0..8].copy_from_slice(&(hop_idx as u64).to_le_bytes());
        nonce[8..16].copy_from_slice(&ephemeral_key[8..16]);
        let start = hop_idx * ONION_HOP_HEADER_LEN;
        blake3_stream_cipher(
            &hop_keys[hop_idx],
            &nonce,
            &mut slots[start..ONION_ROUTING_ENVELOPE_LEN],
        );
    }

    OnionPacket {
        ephemeral_key,
        routing_envelope: slots,
        payload,
    }
}

/// Peels one layer of an incoming onion packet using the relay/target's shared secret.
pub fn peel_onion_layer(
    shared_secret: &[u8; 32],
    hop_idx: usize,
    packet: &OnionPacket,
) -> Result<PeeledHop, OnionError> {
    if packet.routing_envelope.len() < ONION_ROUTING_ENVELOPE_LEN {
        return Err(OnionError::EnvelopeTruncated);
    }

    let mut key_mat = [0u8; 64];
    key_mat[0..32].copy_from_slice(&packet.ephemeral_key);
    key_mat[32..64].copy_from_slice(shared_secret);
    let hop_key = blake3_derive_key("hyperii-hnr:onion-hop-enc:v3", &key_mat);
    let mac_key = blake3_derive_key("hyperii-hnr:onion-hop-mac:v3", &key_mat);

    // Decrypt the remaining envelope starting at slot 0
    let mut decrypted_env = packet.routing_envelope.clone();
    let mut env_nonce = [0u8; 16];
    env_nonce[0..8].copy_from_slice(&(hop_idx as u64).to_le_bytes());
    env_nonce[8..16].copy_from_slice(&packet.ephemeral_key[8..16]);
    blake3_stream_cipher(&hop_key, &env_nonce, &mut decrypted_env);

    // Verify MAC on Slot 0
    let mut expected_mac = [0u8; 16];
    expected_mac.copy_from_slice(&decrypted_env[0..16]);

    let actual_mac = blake3_mac_16(&mac_key, &decrypted_env[16..64]);

    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected_mac[i] ^ actual_mac[i];
    }
    if diff != 0 {
        return Err(OnionError::InvalidHopMac);
    }

    // Decrypt payload layer
    let mut payload = packet.payload.clone();
    let mut payload_nonce = [0u8; 16];
    payload_nonce[0..8].copy_from_slice(&(hop_idx as u64).to_le_bytes());
    payload_nonce[8..16].copy_from_slice(&packet.ephemeral_key[0..8]);
    blake3_stream_cipher(&hop_key, &payload_nonce, &mut payload);

    let is_terminal = decrypted_env[54] == 0x01;
    if is_terminal {
        return Ok(PeeledHop::Terminal { payload });
    }

    let mut next_hgei_bytes = [0u8; 32];
    next_hgei_bytes.copy_from_slice(&decrypted_env[16..48]);
    let next_hgei = HgeiV3(next_hgei_bytes);

    let mut next_ip = [0u8; 4];
    next_ip.copy_from_slice(&decrypted_env[48..52]);

    let next_port = u16::from_le_bytes([decrypted_env[52], decrypted_env[53]]);

    // Shift envelope forward by 64 bytes (discard Slot 0, append random pad at end)
    let mut next_envelope = Vec::with_capacity(ONION_ROUTING_ENVELOPE_LEN);
    next_envelope
        .extend_from_slice(&decrypted_env[ONION_HOP_HEADER_LEN..ONION_ROUTING_ENVELOPE_LEN]);

    let tail_pad = blake3_keyed_hash(shared_secret, &decrypted_env[0..32]);
    let tail_pad_extra = blake3_keyed_hash(shared_secret, &decrypted_env[32..64]);
    next_envelope.extend_from_slice(&tail_pad);
    next_envelope.extend_from_slice(&tail_pad_extra);
    next_envelope.truncate(ONION_ROUTING_ENVELOPE_LEN);

    Ok(PeeledHop::Forward {
        next_hgei,
        next_ip,
        next_port,
        next_packet: OnionPacket {
            ephemeral_key: packet.ephemeral_key,
            routing_envelope: next_envelope,
            payload,
        },
    })
}

// ============================================================================
// 6. DECENTRALIZED P2P ENTITY DISCOVERY (HDS-P2P — Stage 30)
// ============================================================================

/// XOR distance metric between two 256-bit HGEI identities.
pub fn xor_distance(a: &HgeiV3, b: &HgeiV3) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (o, (x, y)) in out.iter_mut().zip(a.0.iter().zip(b.0.iter())) {
        *o = x ^ y;
    }
    out
}

/// Count leading common prefix bits (0..256) between two HGEIs.
pub fn common_prefix_bits(a: &HgeiV3, b: &HgeiV3) -> usize {
    for i in 0..32 {
        let x = a.0[i] ^ b.0[i];
        if x != 0 {
            return i * 8 + (x.leading_zeros() as usize);
        }
    }
    256
}

/// Contact descriptor for a peer node in the decentralized P2P mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdsPeerContact {
    /// Peer HGEI identity.
    pub hgei: HgeiV3,
    /// Peer IPv4 address.
    pub ip: [u8; 4],
    /// Peer UDP port.
    pub port: u16,
    /// Timestamp (UTC epoch seconds) when peer was last active.
    pub last_seen_epoch_s: u64,
}

/// Kademlia-inspired 256-bucket routing table for autonomous peer discovery.
pub struct HdsRoutingTable {
    /// Local node's own HGEI identity.
    pub local_hgei: HgeiV3,
    /// 256 routing buckets, each with capacity K = 8.
    buckets: Vec<Vec<HdsPeerContact>>,
}

impl HdsRoutingTable {
    /// Capacity of each K-bucket.
    pub const K_BUCKET_SIZE: usize = 8;

    /// Instantiates a new 256-bucket routing table centered on `local_hgei`.
    pub fn new(local_hgei: HgeiV3) -> Self {
        Self {
            local_hgei,
            buckets: vec![Vec::new(); 256],
        }
    }

    /// Inserts or updates a contact in the appropriate K-bucket.
    pub fn insert_or_update(&mut self, contact: HdsPeerContact) -> bool {
        if contact.hgei == self.local_hgei {
            return false;
        }
        let prefix = common_prefix_bits(&self.local_hgei, &contact.hgei).min(255);
        let bucket = &mut self.buckets[prefix];

        if let Some(pos) = bucket.iter().position(|c| c.hgei == contact.hgei) {
            bucket.remove(pos);
            bucket.push(contact);
            true
        } else if bucket.len() < Self::K_BUCKET_SIZE {
            bucket.push(contact);
            true
        } else {
            bucket.remove(0);
            bucket.push(contact);
            true
        }
    }

    /// Finds the `count` closest contacts to a given target HGEI using XOR metric.
    pub fn find_closest(&self, target: &HgeiV3, count: usize) -> Vec<HdsPeerContact> {
        let mut all: Vec<HdsPeerContact> = self.buckets.iter().flatten().cloned().collect();
        all.sort_by(|a, b| {
            let dist_a = xor_distance(&a.hgei, target);
            let dist_b = xor_distance(&b.hgei, target);
            dist_a.cmp(&dist_b)
        });
        all.truncate(count);
        all
    }

    /// Returns the total number of unique peers tracked in the routing table.
    pub fn total_peers(&self) -> usize {
        self.buckets.iter().map(|b| b.len()).sum()
    }
}

/// Message types exchanged over UDP for decentralized HDS-P2P mesh discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HdsP2PMessage {
    /// Heartbeat ping.
    Ping {
        /// Sender's HGEI.
        sender: HgeiV3,
        /// Request correlation nonce.
        nonce: u64,
    },
    /// Response to heartbeat ping.
    Pong {
        /// Responder's HGEI.
        sender: HgeiV3,
        /// Echoed correlation nonce.
        nonce: u64,
    },
    /// Request to find the closest nodes to a target HGEI.
    FindNode {
        /// Sender's HGEI.
        sender: HgeiV3,
        /// Target HGEI to query.
        target: HgeiV3,
    },
    /// Response containing the closest known neighbor contacts.
    Neighbors {
        /// Sender's HGEI.
        sender: HgeiV3,
        /// List of neighbor contacts.
        nodes: Vec<HdsPeerContact>,
    },
}

impl HdsP2PMessage {
    /// Serializes the P2P message into binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Ping { sender, nonce } => {
                buf.push(0x01);
                buf.extend_from_slice(&sender.0);
                buf.extend_from_slice(&nonce.to_le_bytes());
            }
            Self::Pong { sender, nonce } => {
                buf.push(0x02);
                buf.extend_from_slice(&sender.0);
                buf.extend_from_slice(&nonce.to_le_bytes());
            }
            Self::FindNode { sender, target } => {
                buf.push(0x03);
                buf.extend_from_slice(&sender.0);
                buf.extend_from_slice(&target.0);
            }
            Self::Neighbors { sender, nodes } => {
                buf.push(0x04);
                buf.extend_from_slice(&sender.0);
                buf.extend_from_slice(&(nodes.len() as u16).to_le_bytes());
                for node in nodes {
                    buf.extend_from_slice(&node.hgei.0);
                    buf.extend_from_slice(&node.ip);
                    buf.extend_from_slice(&node.port.to_le_bytes());
                    buf.extend_from_slice(&node.last_seen_epoch_s.to_le_bytes());
                }
            }
        }
        buf
    }

    /// Deserializes a binary P2P message.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 33 {
            return Err("Payload too short for HDS-P2P message");
        }
        let msg_type = bytes[0];
        let mut sender_bytes = [0u8; 32];
        sender_bytes.copy_from_slice(&bytes[1..33]);
        let sender = HgeiV3(sender_bytes);

        match msg_type {
            0x01 => {
                if bytes.len() < 41 {
                    return Err("Truncated Ping message");
                }
                let nonce = u64::from_le_bytes([
                    bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
                    bytes[40],
                ]);
                Ok(Self::Ping { sender, nonce })
            }
            0x02 => {
                if bytes.len() < 41 {
                    return Err("Truncated Pong message");
                }
                let nonce = u64::from_le_bytes([
                    bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
                    bytes[40],
                ]);
                Ok(Self::Pong { sender, nonce })
            }
            0x03 => {
                if bytes.len() < 65 {
                    return Err("Truncated FindNode message");
                }
                let mut target_bytes = [0u8; 32];
                target_bytes.copy_from_slice(&bytes[33..65]);
                Ok(Self::FindNode {
                    sender,
                    target: HgeiV3(target_bytes),
                })
            }
            0x04 => {
                if bytes.len() < 35 {
                    return Err("Truncated Neighbors header");
                }
                let count = u16::from_le_bytes([bytes[33], bytes[34]]) as usize;
                let mut cursor = 35;
                let mut nodes = Vec::with_capacity(count);
                for _ in 0..count {
                    if bytes.len() < cursor + 46 {
                        return Err("Truncated contact entry in Neighbors message");
                    }
                    let mut hgei = [0u8; 32];
                    hgei.copy_from_slice(&bytes[cursor..cursor + 32]);
                    let mut ip = [0u8; 4];
                    ip.copy_from_slice(&bytes[cursor + 32..cursor + 36]);
                    let port = u16::from_le_bytes([bytes[cursor + 36], bytes[cursor + 37]]);
                    let last_seen = u64::from_le_bytes([
                        bytes[cursor + 38],
                        bytes[cursor + 39],
                        bytes[cursor + 40],
                        bytes[cursor + 41],
                        bytes[cursor + 42],
                        bytes[cursor + 43],
                        bytes[cursor + 44],
                        bytes[cursor + 45],
                    ]);
                    nodes.push(HdsPeerContact {
                        hgei: HgeiV3(hgei),
                        ip,
                        port,
                        last_seen_epoch_s: last_seen,
                    });
                    cursor += 46;
                }
                Ok(Self::Neighbors { sender, nodes })
            }
            _ => Err("Unknown HDS-P2P message type"),
        }
    }
}

// ============================================================================
// 7. BLIND EDGE RELAY FORWARDING DAEMON (Stage 30)
// ============================================================================

/// Real-time operational statistics for the Blind Edge Relay.
#[derive(Debug, Default)]
pub struct BlindRelayTelemetry {
    /// Total received packets.
    pub packets_received: AtomicU64,
    /// Total forwarded packets.
    pub packets_forwarded: AtomicU64,
    /// Packets successfully delivered to local endpoint (terminal).
    pub packets_delivered: AtomicU64,
    /// Packets dropped due to MAC verification failure.
    pub dropped_invalid_mac: AtomicU64,
    /// Packets dropped due to EdgeBloomTrail loop detection.
    pub dropped_bloom_loop: AtomicU64,
}

/// Snapshot of blind relay telemetry counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindRelayTelemetrySnapshot {
    /// Total received packets.
    pub packets_received: u64,
    /// Total forwarded packets.
    pub packets_forwarded: u64,
    /// Packets delivered to local node.
    pub packets_delivered: u64,
    /// Packets dropped due to MAC failure.
    pub dropped_invalid_mac: u64,
    /// Packets dropped due to routing loops.
    pub dropped_bloom_loop: u64,
}

impl BlindRelayTelemetry {
    /// Returns a copy of current telemetry counters.
    pub fn snapshot(&self) -> BlindRelayTelemetrySnapshot {
        BlindRelayTelemetrySnapshot {
            packets_received: self.packets_received.load(Ordering::Relaxed),
            packets_forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            packets_delivered: self.packets_delivered.load(Ordering::Relaxed),
            dropped_invalid_mac: self.dropped_invalid_mac.load(Ordering::Relaxed),
            dropped_bloom_loop: self.dropped_bloom_loop.load(Ordering::Relaxed),
        }
    }
}

/// Blind Edge Relay forwarder daemon orchestrating DRR scheduling, loop suppression, and onion peeling.
pub struct HdsBlindRelayDaemon {
    /// Local node identity.
    pub node_hgei: HgeiV3,
    /// Local node ID for Bloom trail edge recording.
    pub node_id: u32,
    /// Shared secret for onion peeling.
    pub shared_secret: [u8; 32],
    /// 1 KiB Deficit Round Robin relay scheduler (ADR-308).
    pub scheduler: Mutex<DrrRelayScheduler>,
    /// 64-bit cyclic Edge Bloom Trail preventing routing loops (ADR-305).
    pub bloom_trail: Mutex<EdgeBloomTrail>,
    /// P2P routing table for next-hop address lookups.
    pub routing_table: RwLock<HdsRoutingTable>,
    /// Operational telemetry counters.
    pub telemetry: Arc<BlindRelayTelemetry>,
}

impl HdsBlindRelayDaemon {
    /// Instantiates a new Blind Edge Relay daemon.
    pub fn new(node_hgei: HgeiV3, node_id: u32, shared_secret: [u8; 32]) -> Self {
        Self {
            node_hgei,
            node_id,
            shared_secret,
            scheduler: Mutex::new(DrrRelayScheduler::new()),
            bloom_trail: Mutex::new(EdgeBloomTrail::new()),
            routing_table: RwLock::new(HdsRoutingTable::new(node_hgei)),
            telemetry: Arc::new(BlindRelayTelemetry::default()),
        }
    }

    /// Ingests and processes an incoming raw UDP onion frame.
    pub fn process_packet(
        &self,
        sender_node_id: u32,
        hop_idx: usize,
        raw_bytes: &[u8],
    ) -> Result<PeeledHop, OnionError> {
        self.telemetry
            .packets_received
            .fetch_add(1, Ordering::Relaxed);

        // 1. Loop Check via EdgeBloomTrail
        {
            let bloom = self.bloom_trail.lock().unwrap();
            if bloom.contains_edge(sender_node_id, self.node_id) {
                self.telemetry
                    .dropped_bloom_loop
                    .fetch_add(1, Ordering::Relaxed);
                return Err(OnionError::LoopDetected);
            }
        }

        // 2. Decode Onion Packet
        let onion_pkt = match OnionPacket::decode(raw_bytes) {
            Ok(p) => p,
            Err(e) => {
                self.telemetry
                    .dropped_invalid_mac
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };

        // 3. Peel Layer
        let peeled = match peel_onion_layer(&self.shared_secret, hop_idx, &onion_pkt) {
            Ok(p) => p,
            Err(e) => {
                self.telemetry
                    .dropped_invalid_mac
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };

        // 4. Record Edge in Bloom Trail & Enqueue into DRR Scheduler
        {
            let mut bloom = self.bloom_trail.lock().unwrap();
            bloom.record_edge(sender_node_id, self.node_id);
        }

        match &peeled {
            PeeledHop::Forward { next_packet, .. } => {
                let mut sched = self.scheduler.lock().unwrap();
                sched.enqueue_frame(TrafficClass::P1RealtimeRpc, 1, &next_packet.payload);
                self.telemetry
                    .packets_forwarded
                    .fetch_add(1, Ordering::Relaxed);
            }
            PeeledHop::Terminal { .. } => {
                self.telemetry
                    .packets_delivered
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        Ok(peeled)
    }

    /// Takes a telemetry snapshot.
    pub fn telemetry(&self) -> BlindRelayTelemetrySnapshot {
        self.telemetry.snapshot()
    }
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

    #[test]
    fn test_onion_multi_hop_route_wrapping_and_peeling() {
        let hop1_hgei = HgeiV3([0x11u8; 32]);
        let hop1_secret = [0x11u8; 32];
        let hop2_hgei = HgeiV3([0x22u8; 32]);
        let hop2_secret = [0x22u8; 32];
        let dest_hgei = HgeiV3([0x33u8; 32]);
        let dest_secret = [0x33u8; 32];

        let route = vec![
            OnionHopTarget {
                target_hgei: hop1_hgei,
                shared_secret: hop1_secret,
                ip: [192, 168, 1, 10],
                port: 8081,
            },
            OnionHopTarget {
                target_hgei: hop2_hgei,
                shared_secret: hop2_secret,
                ip: [192, 168, 1, 20],
                port: 8082,
            },
            OnionHopTarget {
                target_hgei: dest_hgei,
                shared_secret: dest_secret,
                ip: [192, 168, 1, 30],
                port: 8083,
            },
        ];

        let secret_payload = b"TOP-SECRET-HYPERII-MULTI-HOP-RPC";
        let ephemeral_seed = [0x77u8; 32];

        // 1. Client wraps onion packet for 3-hop journey
        let packet = wrap_onion_packet(&ephemeral_seed, &route, secret_payload);
        let wire_bytes = packet.encode();
        let decoded = OnionPacket::decode(&wire_bytes).expect("Valid wire decoding");
        assert_eq!(decoded.routing_envelope.len(), ONION_ROUTING_ENVELOPE_LEN);

        // 2. Relay 1 receives and peels Layer 0 -> forwards to Relay 2
        let peel1 = peel_onion_layer(&hop1_secret, 0, &decoded).expect("Relay 1 peeling success");
        match peel1 {
            PeeledHop::Forward {
                next_hgei,
                next_ip,
                next_port,
                next_packet,
            } => {
                assert_eq!(next_hgei, hop2_hgei);
                assert_eq!(next_ip, [192, 168, 1, 20]);
                assert_eq!(next_port, 8082);

                // 3. Relay 2 receives and peels Layer 1 -> forwards to Destination
                let peel2 = peel_onion_layer(&hop2_secret, 1, &next_packet)
                    .expect("Relay 2 peeling success");
                match peel2 {
                    PeeledHop::Forward {
                        next_hgei: dest_id,
                        next_ip: d_ip,
                        next_port: d_port,
                        next_packet: final_onion,
                    } => {
                        assert_eq!(dest_id, dest_hgei);
                        assert_eq!(d_ip, [192, 168, 1, 30]);
                        assert_eq!(d_port, 8083);

                        // 4. Destination receives and peels Layer 2 -> Terminal payload
                        let peel3 = peel_onion_layer(&dest_secret, 2, &final_onion)
                            .expect("Destination peeling success");
                        match peel3 {
                            PeeledHop::Terminal { payload } => {
                                assert_eq!(&payload, secret_payload);
                            }
                            _ => panic!("Expected terminal hop at destination"),
                        }
                    }
                    _ => panic!("Expected forward hop at Relay 2"),
                }
            }
            _ => panic!("Expected forward hop at Relay 1"),
        }
    }

    #[test]
    fn test_kademlia_routing_table_xor_distance_and_closest_nodes() {
        let local_hgei = HgeiV3([0x00u8; 32]);
        let mut table = HdsRoutingTable::new(local_hgei);

        let p1 = HdsPeerContact {
            hgei: HgeiV3([0x80u8; 32]), // Prefix bit 0 differs
            ip: [10, 0, 0, 1],
            port: 9001,
            last_seen_epoch_s: 1000,
        };
        let p2 = HdsPeerContact {
            hgei: HgeiV3([0x01u8; 32]), // Prefix 7 matching bits
            ip: [10, 0, 0, 2],
            port: 9002,
            last_seen_epoch_s: 1000,
        };
        let p3 = HdsPeerContact {
            hgei: HgeiV3([0x02u8; 32]), // Prefix 6 matching bits
            ip: [10, 0, 0, 3],
            port: 9003,
            last_seen_epoch_s: 1000,
        };

        assert!(table.insert_or_update(p1.clone()));
        assert!(table.insert_or_update(p2.clone()));
        assert!(table.insert_or_update(p3.clone()));
        assert_eq!(table.total_peers(), 3);

        // Target close to p2
        let target = HgeiV3([0x01u8; 32]);
        let closest = table.find_closest(&target, 2);
        assert_eq!(closest.len(), 2);
        assert_eq!(closest[0].hgei, p2.hgei); // Distance 0
    }

    #[test]
    fn test_blind_relay_daemon_loop_detection_and_drr() {
        let relay_hgei = HgeiV3([0xAAu8; 32]);
        let relay_secret = [0x55u8; 32];
        let daemon = HdsBlindRelayDaemon::new(relay_hgei, 100, relay_secret);

        let target = OnionHopTarget {
            target_hgei: relay_hgei,
            shared_secret: relay_secret,
            ip: [127, 0, 0, 1],
            port: 8080,
        };

        let pkt = wrap_onion_packet(&[0x11u8; 32], &[target], b"ping");
        let raw = pkt.encode();

        // Ingest from sender 50
        let res = daemon.process_packet(50, 0, &raw).expect("Ingest ok");
        assert!(matches!(res, PeeledHop::Terminal { .. }));

        // Replaying immediately from sender 50 triggers loop detection in Bloom trail
        let loop_res = daemon.process_packet(50, 0, &raw);
        assert_eq!(loop_res, Err(OnionError::LoopDetected));

        let snap = daemon.telemetry();
        assert_eq!(snap.packets_received, 2);
        assert_eq!(snap.packets_delivered, 1);
        assert_eq!(snap.dropped_bloom_loop, 1);
    }
}
